// Package registration implements the "register" method. Rules are
// applied in a fixed order; the first failure decides the error code.
package registration

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/hylswind/guestack-server/internal/binding"
	"github.com/hylswind/guestack-server/internal/epoch"
	"github.com/hylswind/guestack-server/internal/google"
	"github.com/hylswind/guestack-server/internal/issuer"
	"github.com/hylswind/guestack-server/internal/jose"
	"github.com/hylswind/guestack-server/internal/jwks"
	"github.com/hylswind/guestack-server/internal/phone"
	"github.com/hylswind/guestack-server/internal/safelog"
	"github.com/hylswind/guestack-server/internal/secret"
	"github.com/hylswind/guestack-server/internal/telegram"
)

// Code is a registration error code. The set is closed.
type Code string

const (
	OK               Code = ""
	BadRequest       Code = "bad_request"
	IDTokenInvalid   Code = "id_token_invalid"
	KeyBindingFailed Code = "key_binding_failed"
	PopInvalid       Code = "pop_invalid"
	CodeInvalid      Code = "code_invalid"
	PhoneNotShared   Code = "phone_not_shared"
	PhoneNotVerified Code = "phone_not_verified"
	PhoneNotAllowed  Code = "phone_not_allowed"
	EpochNotActive   Code = "epoch_not_active"
	Internal         Code = "internal"
)

// TokenVerifier verifies Telegram id_tokens.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*telegram.Claims, error)
}

// Service registers users.
type Service struct {
	tg     TokenVerifier
	google *google.Client
	secret *secret.Secret
	issuer *issuer.Issuer
	window epoch.Window
	boot   string
}

// New returns a Service. boot is b64u of the 8 random bytes chosen at start.
func New(tg TokenVerifier, g *google.Client, s *secret.Secret, iss *issuer.Issuer, w epoch.Window, boot string) *Service {
	return &Service{tg: tg, google: g, secret: s, issuer: iss, window: w, boot: boot}
}

// Register handles params of a register request. It returns the identity
// token, or a code. It never returns input data in any form.
func (s *Service) Register(ctx context.Context, params json.RawMessage) (string, Code) {
	identity, code := s.register(ctx, params)
	count(code)
	return identity, code
}

func (s *Service) register(ctx context.Context, params json.RawMessage) (string, Code) {
	// Rule 1 starts with the provider; each provider's rule 1 then checks the
	// remaining members.
	var p struct {
		Provider string `json:"provider"`
	}
	if json.Unmarshal(params, &p) != nil {
		return "", BadRequest
	}
	switch p.Provider {
	case "telegram":
		return s.registerTelegram(ctx, params)
	case "google":
		return s.registerGoogle(ctx, params)
	}
	return "", BadRequest
}

func (s *Service) registerTelegram(ctx context.Context, params json.RawMessage) (string, Code) {
	// Rule 1: {provider, id_token, jwk, pop}, each present and of the right
	// type, and nothing else.
	var p struct {
		Provider string          `json:"provider"`
		IDToken  string          `json:"id_token"`
		JWK      json.RawMessage `json:"jwk"`
		Pop      string          `json:"pop"`
	}
	if jose.DecodeJSON(params, &p) != nil || p.IDToken == "" || p.Pop == "" || len(p.JWK) == 0 || p.JWK[0] != '{' {
		return "", BadRequest
	}
	idToken, pop := p.IDToken, p.Pop

	// Rules 2–3: the id_token.
	claims, err := s.tg.Verify(ctx, idToken)
	switch {
	case errors.Is(err, jwks.ErrUnavailable):
		return "", Internal
	case err != nil:
		return "", IDTokenInvalid
	}

	// Rule 4: the user key.
	jwk, err := jose.ParseP256JWK(p.JWK)
	if err != nil {
		return "", BadRequest
	}

	// Rule 5: key binding.
	if !claims.HasNonce || !binding.NonceMatches(jwk, claims.Nonce) {
		return "", KeyBindingFailed
	}

	// Rule 6: proof of possession.
	if binding.VerifyPop(pop, jwk, idToken) != nil {
		return "", PopInvalid
	}

	// Rule 7: epoch gate on the Telegram-signed iat.
	if !s.window.Contains(claims.Iat) {
		return "", EpochNotActive
	}

	// Rules 8–10: phone.
	if !claims.HasPhone {
		return "", PhoneNotShared
	}
	normalized, err := phone.Normalize(claims.PhoneNumber)
	if err != nil {
		return "", IDTokenInvalid
	}
	if phone.Check(normalized) != nil {
		return "", PhoneNotAllowed
	}
	return s.issue(ctx, normalized, jwk)
}

// revokeTimeout bounds the revocation, which runs even when the request's
// context has ended.
const revokeTimeout = 10 * time.Second

func (s *Service) registerGoogle(ctx context.Context, params json.RawMessage) (string, Code) {
	// Rule 1: {provider, code, redirect_uri, jwk, pop}, each present and of
	// the right type, and nothing else.
	var p struct {
		Provider    string          `json:"provider"`
		Code        string          `json:"code"`
		RedirectURI string          `json:"redirect_uri"`
		JWK         json.RawMessage `json:"jwk"`
		Pop         string          `json:"pop"`
	}
	if jose.DecodeJSON(params, &p) != nil || p.Code == "" || p.RedirectURI == "" || p.Pop == "" || len(p.JWK) == 0 || p.JWK[0] != '{' {
		return "", BadRequest
	}

	// Rule 2: redirect_uri is a bare https: origin. It is passed to Google
	// unchanged; a wrong origin only makes Google refuse the exchange.
	if !google.RedirectURIOK(p.RedirectURI) {
		return "", BadRequest
	}

	// Rule 3: the user key.
	jwk, err := jose.ParseP256JWK(p.JWK)
	if err != nil {
		return "", BadRequest
	}

	// Rule 4: proof of possession over the code. Checked before the
	// exchange, so a request that fails here does not use up the code.
	if binding.VerifyPop(p.Pop, jwk, p.Code) != nil {
		return "", PopInvalid
	}

	// Rule 5: the exchange.
	tokens, err := s.google.Exchange(ctx, p.Code, p.RedirectURI)
	switch {
	case errors.Is(err, google.ErrNoSecret):
		return "", Internal
	case err != nil:
		return "", CodeInvalid
	}
	// From here on, whatever the outcome, the grant is revoked before the
	// response is sent. A failed revocation is counted and otherwise ignored.
	defer func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeTimeout)
		defer cancel()
		if s.google.Revoke(rctx, tokens.AccessToken) != nil {
			safelog.GoogleRevokeErr.Inc()
		} else {
			safelog.GoogleRevokeOK.Inc()
		}
	}()

	// Rule 6: the id_token.
	claims, err := s.google.VerifyIDToken(ctx, tokens.IDToken)
	switch {
	case errors.Is(err, jwks.ErrUnavailable):
		return "", Internal
	case err != nil:
		return "", IDTokenInvalid
	}

	// Rule 7: epoch gate on the Google-signed iat.
	if !s.window.Contains(claims.Iat) {
		return "", EpochNotActive
	}

	// Rules 8–13: the primary phone number.
	if !tokens.PhoneScope {
		return "", PhoneNotShared
	}
	ph, err := s.google.PrimaryPhone(ctx, tokens.AccessToken)
	if err != nil {
		return "", Internal
	}
	if ph == nil {
		return "", PhoneNotShared
	}
	if !ph.Verified {
		return "", PhoneNotVerified
	}
	if ph.SourceID != claims.Sub {
		return "", IDTokenInvalid
	}
	normalized, err := phone.Normalize(ph.CanonicalForm)
	if err != nil {
		return "", PhoneNotShared
	}
	if phone.Check(normalized) != nil {
		return "", PhoneNotAllowed
	}
	return s.issue(ctx, normalized, jwk)
}

// issue signs the identity token. Nothing in it shows the provider.
func (s *Service) issue(ctx context.Context, normalized string, jwk *jose.P256JWK) (string, Code) {
	identity, err := s.issuer.Issue(ctx, issuer.Claims{
		Sub:  s.secret.GuestID(normalized),
		Exp:  s.window.End,
		Boot: s.boot,
		Cnf:  jwk,
	})
	if err != nil {
		return "", Internal
	}
	return identity, OK
}

func count(c Code) {
	switch c {
	case OK:
		safelog.RegisterOK.Inc()
	case BadRequest:
		safelog.ErrBadRequest.Inc()
	case IDTokenInvalid:
		safelog.ErrIDToken.Inc()
	case KeyBindingFailed:
		safelog.ErrKeyBinding.Inc()
	case PopInvalid:
		safelog.ErrPop.Inc()
	case CodeInvalid:
		safelog.ErrCode.Inc()
	case PhoneNotShared:
		safelog.ErrPhoneShared.Inc()
	case PhoneNotVerified:
		safelog.ErrPhoneVerified.Inc()
	case PhoneNotAllowed:
		safelog.ErrPhoneAllowed.Inc()
	case EpochNotActive:
		safelog.ErrEpoch.Inc()
	default:
		safelog.ErrInternal.Inc()
	}
}
