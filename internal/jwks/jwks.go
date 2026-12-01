// Package jwks verifies a login provider's id_token against that provider's
// published key set (Telegram and Google both publish one).
//
// JWS parsing, signature verification and JWK parsing use go-jose, a
// maintained JOSE library with no dependencies outside the standard library,
// rather than a hand-written implementation of RFC 7515, 7517 and 7518. Which
// algorithms and keys are accepted stays here; the claim checks stay with
// each provider.
package jwks

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/hylswind/guestack-server/internal/jose"
)

// Fixed errors; none carries token data.
var (
	// ErrInvalid: the id_token fails verification (→ id_token_invalid).
	ErrInvalid = errors.New("jwks: id_token invalid")
	// ErrUnavailable: keys could not be obtained (→ internal).
	ErrUnavailable = errors.New("jwks: keys unavailable")
	// ErrUnknownKey: the kid is not in the key set (→ id_token_invalid).
	ErrUnknownKey = errors.New("jwks: unknown key")
)

// Key is one usable verification key from a key set.
type Key struct {
	Alg string // "RS256" or "ES256"
	Pub crypto.PublicKey
}

// KeySet returns the key for a kid.
type KeySet interface {
	Key(ctx context.Context, kid string) (Key, error)
}

// Verify checks a compact JWS against keys and returns its payload. The
// header's alg must be one of algs and match the key's type. Returns
// ErrInvalid, ErrUnknownKey, or ErrUnavailable.
func Verify(ctx context.Context, keys KeySet, token string, algs ...gojose.SignatureAlgorithm) ([]byte, error) {
	if len(token) > jose.MaxCompactLen {
		return nil, ErrInvalid
	}
	jws, err := gojose.ParseSignedCompact(token, algs)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, ErrInvalid
	}
	// No critical header extension is supported. go-jose would accept "b64"
	// (RFC 7797), which changes what the signature covers.
	hdr := jws.Signatures[0].Header
	if _, ok := hdr.ExtraHeaders["crit"]; ok {
		return nil, ErrInvalid
	}
	key, err := keys.Key(ctx, hdr.KeyID)
	if err != nil {
		return nil, err
	}
	if key.Alg != hdr.Algorithm {
		return nil, ErrInvalid
	}
	payload, err := jws.Verify(key.Pub)
	if err != nil {
		return nil, ErrInvalid
	}
	return payload, nil
}

// Parse extracts the usable keys: RSA ≥ 2048 bits for RS256 and EC P-256
// for ES256. Other keys (EdDSA, secp256k1, encryption keys) and entries that
// do not parse are skipped. An error means the document itself is malformed.
func Parse(data []byte) (map[string]Key, error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.Keys == nil {
		return nil, ErrUnavailable
	}
	// Entries are parsed one by one: go-jose rejects a key on a curve it does
	// not support, such as secp256k1, and that must not discard the others.
	out := make(map[string]Key)
	for _, e := range doc.Keys {
		if kid, k, ok := parseJWK(e); ok {
			out[kid] = k
		}
	}
	return out, nil
}

func parseJWK(raw json.RawMessage) (string, Key, bool) {
	var k gojose.JSONWebKey
	if k.UnmarshalJSON(raw) != nil || k.KeyID == "" || !k.IsPublic() || (k.Use != "" && k.Use != "sig") {
		return "", Key{}, false
	}
	switch pub := k.Key.(type) {
	case *rsa.PublicKey:
		if (k.Algorithm != "" && k.Algorithm != "RS256") || pub.N.BitLen() < 2048 {
			return "", Key{}, false
		}
		return k.KeyID, Key{Alg: "RS256", Pub: pub}, true
	case *ecdsa.PublicKey:
		if (k.Algorithm != "" && k.Algorithm != "ES256") || pub.Curve != elliptic.P256() {
			return "", Key{}, false
		}
		return k.KeyID, Key{Alg: "ES256", Pub: pub}, true
	}
	return "", Key{}, false
}

// StaticKeys is a fixed key set (dev build and tests).
type StaticKeys map[string]Key

// Key implements KeySet.
func (s StaticKeys) Key(_ context.Context, kid string) (Key, error) {
	if k, ok := s[kid]; ok {
		return k, nil
	}
	return Key{}, ErrUnknownKey
}
