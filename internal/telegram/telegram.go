// Package telegram verifies Telegram login id_tokens against Telegram's
// JWKS.
//
// The issuer, the JWKS URL and the client ID are compile-time constants
// and part of the measured image: nothing at run time can change them.
package telegram

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/hylswind/guestack-server/internal/jwks"
	"github.com/hylswind/guestack-server/internal/safelog"
)

const (
	// Issuer is the required "iss".
	Issuer = "https://oauth.telegram.org"
	// JWKSURL is the only URL the backend fetches keys from.
	JWKSURL = "https://oauth.telegram.org/.well-known/jwks.json"
)

// NewFetcher returns the production key set: Telegram's JWKS from JWKSURL.
func NewFetcher() *jwks.Fetcher {
	return jwks.NewFetcher(JWKSURL, safelog.TelegramJWKSOK, safelog.TelegramJWKSErr)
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
	keys     jwks.KeySet
	clientID string
	now      func() time.Time
}

// NewVerifier returns a verifier. clientID is the bot ID.
func NewVerifier(keys jwks.KeySet, clientID int64) *Verifier {
	return &Verifier{keys: keys, clientID: strconv.FormatInt(clientID, 10), now: time.Now}
}

// Verify checks signature (RS256 or ES256), iss, aud and exp, and extracts
// the claims. Returns jwks.ErrInvalid, jwks.ErrUnknownKey, or
// jwks.ErrUnavailable.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	payload, err := jwks.Verify(ctx, v.keys, token, gojose.RS256, gojose.ES256)
	if err != nil {
		return nil, err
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
		return nil, jwks.ErrInvalid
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
