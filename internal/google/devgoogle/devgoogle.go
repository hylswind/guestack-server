//go:build dev

// Package devgoogle stands in for Google's token, People and revocation
// endpoints in the dev build, so that Google login can be tested without
// Google. It is an http.RoundTripper under the production google.Client, so
// the production request and response handling runs unchanged.
//
// A dev authorization code encodes the whole scenario: Code(Scenario{…}).
// The stand-in keeps no state except a count of revocations.
package devgoogle

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hylswind/guestack-server/internal/devkeys"
	"github.com/hylswind/guestack-server/internal/google"
	"github.com/hylswind/guestack-server/internal/jose"
	"github.com/hylswind/guestack-server/internal/jwks"
)

// Fixed profile claims of every dev id_token. In production they are the
// user's private data, so tests check that they never appear in any output.
const (
	Name    = "Dev Google User Sentinel"
	Picture = "https://dev.invalid/google-picture-sentinel.png"
)

const (
	codePrefix    = "dev-google-code."
	accessPrefix  = "dev-google-access."
	refreshPrefix = "dev-google-refresh."
)

// Scenario is what a dev authorization code carries.
type Scenario struct {
	// Sub is the Google account ID ("sub" of the id_token).
	Sub string `json:"sub"`
	// Iat and Exp of the id_token. Zero: Iat is the time of the exchange and
	// Exp is Iat + 3600.
	Iat int64 `json:"iat,omitempty"`
	Exp int64 `json:"exp,omitempty"`
	// PhoneNumbers is what the People API returns, in this order.
	PhoneNumbers []PhoneNumber `json:"phone_numbers,omitempty"`
	// NoPhoneScope: the user unticked the phone scope on the consent screen.
	NoPhoneScope bool `json:"no_phone_scope,omitempty"`
	// RevokeFails: the revocation endpoint answers with an error.
	RevokeFails bool `json:"revoke_fails,omitempty"`
}

// PhoneNumber is one People API phone number entry.
type PhoneNumber struct {
	CanonicalForm string `json:"canonical_form,omitempty"`
	Primary       bool   `json:"primary,omitempty"`
	Verified      bool   `json:"verified,omitempty"`
	// SourceID is metadata.source.id. Empty: the same as Sub.
	SourceID string `json:"source_id,omitempty"`
}

// Code returns the dev authorization code for s:
// "dev-google-code." ‖ b64u(JSON of s).
func Code(s Scenario) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return codePrefix + jose.B64(b)
}

// AccessToken and RefreshToken return the tokens the stand-in issues for a
// code.
func AccessToken(code string) string  { return accessPrefix + strings.TrimPrefix(code, codePrefix) }
func RefreshToken(code string) string { return refreshPrefix + strings.TrimPrefix(code, codePrefix) }

func decode(prefix, s string) (Scenario, bool) {
	var sc Scenario
	rest, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return sc, false
	}
	b, err := jose.DecodeB64(rest)
	if err != nil || jose.DecodeJSON(b, &sc) != nil || sc.Sub == "" {
		return sc, false
	}
	return sc, true
}

// Keys is the key set the dev build verifies Google id_tokens with.
func Keys() jwks.StaticKeys {
	return jwks.StaticKeys{devkeys.GoogleRS256Kid: {Alg: "RS256", Pub: &devkeys.GoogleRS256().PublicKey}}
}

// IDToken returns the id_token the stand-in issues for s at time now. It is
// deterministic (RS256 signatures are), so tests can look for it in output.
func IDToken(s Scenario, now time.Time) string {
	if s.Iat == 0 {
		s.Iat = now.Unix()
	}
	if s.Exp == 0 {
		s.Exp = s.Iat + 3600
	}
	claims, _ := json.Marshal(map[string]any{
		"iss": google.Issuer, "aud": devkeys.GoogleClientID, "azp": devkeys.GoogleClientID,
		"sub": s.Sub, "iat": s.Iat, "exp": s.Exp,
		"name": Name, "picture": Picture, "given_name": "Dev", "family_name": "User",
	})
	input := jose.B64([]byte(`{"alg":"RS256","kid":"`+devkeys.GoogleRS256Kid+`","typ":"JWT"}`)) + "." + jose.B64(claims)
	d := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, devkeys.GoogleRS256(), crypto.SHA256, d[:])
	if err != nil {
		panic(err)
	}
	return input + "." + jose.B64(sig)
}

// Standin is the stand-in transport.
type Standin struct {
	revoked atomic.Int64
	now     func() time.Time
}

// New returns a stand-in.
func New() *Standin { return &Standin{now: time.Now} }

// Client returns a production google.Client that talks to the stand-in.
// secret "" simulates a secret that could not be read at startup.
func (s *Standin) Client(secret string) *google.Client {
	return google.New(google.NewHTTPClient(s), Keys(), devkeys.GoogleClientID, secret)
}

// Revocations is the number of successful revocations so far.
func (s *Standin) Revocations() int64 { return s.revoked.Load() }

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

var (
	tokenURL  = mustURL(google.TokenURL)
	peopleURL = mustURL(google.PeopleURL)
	revokeURL = mustURL(google.RevokeURL)
)

func same(a, b *url.URL) bool { return a.Scheme == b.Scheme && a.Host == b.Host && a.Path == b.Path }

// RoundTrip implements http.RoundTripper.
func (s *Standin) RoundTrip(req *http.Request) (*http.Response, error) {
	var form url.Values
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		req.Body.Close()
		form, _ = url.ParseQuery(string(b))
	}
	switch {
	case req.Method == http.MethodPost && same(req.URL, tokenURL):
		return s.token(req, form), nil
	case req.Method == http.MethodGet && same(req.URL, peopleURL) && req.URL.RawQuery == peopleURL.RawQuery:
		return s.people(req), nil
	case req.Method == http.MethodPost && same(req.URL, revokeURL):
		return s.revoke(req, form), nil
	}
	return reply(req, http.StatusNotFound, `{"error":"not_found"}`), nil
}

func (s *Standin) token(req *http.Request, form url.Values) *http.Response {
	sc, ok := decode(codePrefix, form.Get("code"))
	if !ok || form.Get("client_id") != devkeys.GoogleClientID || form.Get("client_secret") != devkeys.GoogleClientSecret ||
		form.Get("grant_type") != "authorization_code" || form.Get("redirect_uri") == "" {
		return reply(req, http.StatusBadRequest, `{"error":"invalid_grant"}`)
	}
	scope := "openid https://www.googleapis.com/auth/userinfo.profile"
	if !sc.NoPhoneScope {
		scope += " " + google.PhoneScope
	}
	code := form.Get("code")
	b, _ := json.Marshal(map[string]any{
		"access_token": AccessToken(code), "refresh_token": RefreshToken(code), "expires_in": 3599,
		"token_type": "Bearer", "scope": scope, "id_token": IDToken(sc, s.now()),
	})
	return reply(req, http.StatusOK, string(b))
}

func (s *Standin) people(req *http.Request) *http.Response {
	tok, _ := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	sc, ok := decode(accessPrefix, tok)
	if !ok {
		return reply(req, http.StatusUnauthorized, `{"error":{"code":401}}`)
	}
	type source struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	type metadata struct {
		Primary  bool   `json:"primary,omitempty"`
		Verified bool   `json:"verified,omitempty"`
		Source   source `json:"source"`
	}
	type entry struct {
		Metadata      metadata `json:"metadata"`
		Value         string   `json:"value"`
		CanonicalForm string   `json:"canonicalForm,omitempty"`
		Type          string   `json:"type"`
	}
	out := struct {
		ResourceName string  `json:"resourceName"`
		PhoneNumbers []entry `json:"phoneNumbers,omitempty"`
	}{ResourceName: "people/" + sc.Sub}
	for _, p := range sc.PhoneNumbers {
		id := p.SourceID
		if id == "" {
			id = sc.Sub
		}
		out.PhoneNumbers = append(out.PhoneNumbers, entry{
			Metadata: metadata{Primary: p.Primary, Verified: p.Verified, Source: source{"PROFILE", id}},
			Value:    p.CanonicalForm, CanonicalForm: p.CanonicalForm, Type: "mobile",
		})
	}
	b, _ := json.Marshal(out)
	return reply(req, http.StatusOK, string(b))
}

func (s *Standin) revoke(req *http.Request, form url.Values) *http.Response {
	sc, ok := decode(accessPrefix, form.Get("token"))
	if !ok || sc.RevokeFails {
		return reply(req, http.StatusBadRequest, `{"error":"invalid_token"}`)
	}
	s.revoked.Add(1)
	return reply(req, http.StatusOK, `{}`)
}

func reply(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Status: http.StatusText(status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   io.NopCloser(bytes.NewReader([]byte(body))), ContentLength: int64(len(body)),
		Request: req,
	}
}
