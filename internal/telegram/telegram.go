// Package telegram verifies Telegram login id_tokens against Telegram's
// JWKS.
//
// The issuer, the JWKS URL and the client ID are compile-time constants
// and part of the measured image: nothing at run time can change them.
//
// JWS parsing, signature verification and JWK parsing use go-jose, a
// maintained JOSE library with no dependencies outside the standard library,
// rather than a hand-written implementation of RFC 7515, 7517 and 7518. Which
// algorithms and keys are accepted, and every claim check, stay here.
package telegram

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/hylswind/guestack-server/internal/jose"
)

const (
	// Issuer is the required "iss".
	Issuer = "https://oauth.telegram.org"
	// JWKSURL is the only URL the backend fetches keys from.
	JWKSURL = "https://oauth.telegram.org/.well-known/jwks.json"
)

// Fixed errors; none carries token data.
var (
	// ErrInvalid: the id_token fails verification (→ id_token_invalid).
	ErrInvalid = errors.New("telegram: id_token invalid")
	// ErrUnavailable: keys could not be obtained (→ internal).
	ErrUnavailable = errors.New("telegram: keys unavailable")
	// ErrUnknownKey: the kid is not in the JWKS (→ id_token_invalid).
	ErrUnknownKey = errors.New("telegram: unknown key")
)

// Key is one usable verification key from the JWKS.
type Key struct {
	Alg string // "RS256" or "ES256"
	Pub crypto.PublicKey
}

// KeySet returns the key for a kid.
type KeySet interface {
	Key(ctx context.Context, kid string) (Key, error)
}

// Claims are the id_token claims registration uses. The token is verified
// before Claims is returned.
type Claims struct {
	Iat         int64
	Nonce       string
	HasNonce    bool
	PhoneNumber string
	HasPhone    bool
}

// Verifier verifies id_tokens for one client ID.
type Verifier struct {
	keys     KeySet
	clientID string
	now      func() time.Time
}

// NewVerifier returns a verifier. clientID is the bot ID.
func NewVerifier(keys KeySet, clientID int64) *Verifier {
	return &Verifier{keys: keys, clientID: strconv.FormatInt(clientID, 10), now: time.Now}
}

// Verify checks signature, alg, iss, aud and exp, and extracts the claims.
// Returns ErrInvalid, ErrUnknownKey, or ErrUnavailable.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	if len(token) > jose.MaxCompactLen {
		return nil, ErrInvalid
	}
	jws, err := gojose.ParseSignedCompact(token, []gojose.SignatureAlgorithm{gojose.RS256, gojose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return nil, ErrInvalid
	}
	// No critical header extension is supported. go-jose would accept "b64"
	// (RFC 7797), which changes what the signature covers.
	hdr := jws.Signatures[0].Header
	if _, ok := hdr.ExtraHeaders["crit"]; ok {
		return nil, ErrInvalid
	}
	key, err := v.keys.Key(ctx, hdr.KeyID)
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
	return v.claims(payload)
}

func (v *Verifier) claims(payload []byte) (*Claims, error) {
	var c struct {
		Iss   string          `json:"iss"`
		Aud   json.RawMessage `json:"aud"`
		Exp   *int64          `json:"exp"`
		Iat   *int64          `json:"iat"`
		Nonce *string         `json:"nonce"`
		Phone *string         `json:"phone_number"`
	}
	if json.Unmarshal(payload, &c) != nil || c.Iss != Issuer || !v.audOK(c.Aud) ||
		c.Exp == nil || c.Iat == nil || v.now().Unix() >= *c.Exp {
		return nil, ErrInvalid
	}
	out := &Claims{Iat: *c.Iat}
	if c.Nonce != nil {
		out.Nonce, out.HasNonce = *c.Nonce, true
	}
	if c.Phone != nil {
		out.PhoneNumber, out.HasPhone = *c.Phone, true
	}
	return out, nil
}

// audOK accepts the client ID as a string, or a one-element array of it.
func (v *Verifier) audOK(raw json.RawMessage) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == v.clientID
	}
	var arr []string
	return json.Unmarshal(raw, &arr) == nil && len(arr) == 1 && arr[0] == v.clientID
}

// ParseJWKS extracts the usable keys: RSA ≥ 2048 bits for RS256 and EC P-256
// for ES256. Other keys (EdDSA, secp256k1, encryption keys) and entries that
// do not parse are skipped. An error means the document itself is malformed.
func ParseJWKS(data []byte) (map[string]Key, error) {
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
