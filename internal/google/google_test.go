package google

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hylswind/guestack-server/internal/jose"
	"github.com/hylswind/guestack-server/internal/jwks"
)

const testClientID = "test-client.apps.googleusercontent.com"

var (
	rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _  = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
)

// roundTrip answers every request with fn.
type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func reply(status int, body string, header ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

func client(fn roundTrip, secret string) *Client {
	keys := jwks.StaticKeys{
		"rsa": {Alg: "RS256", Pub: &rsaKey.PublicKey},
		"ec":  {Alg: "ES256", Pub: &ecKey.PublicKey},
	}
	return New(NewHTTPClient(fn), keys, testClientID, secret)
}

func mint(t *testing.T, header string, claims map[string]any) string {
	t.Helper()
	payload, _ := json.Marshal(claims)
	input := jose.B64([]byte(header)) + "." + jose.B64(payload)
	var sig []byte
	if strings.Contains(header, `"ES256"`) {
		sig, _ = jose.SignES256(ecKey, input)
	} else {
		d := sha256.Sum256([]byte(input))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
	}
	return input + "." + jose.B64(sig)
}

func claims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": Issuer, "aud": testClientID, "sub": "1234", "iat": now, "exp": now + 3600, "name": "x"}
}

func TestVerifyIDToken(t *testing.T) {
	c := client(nil, "s")
	rs := `{"alg":"RS256","kid":"rsa","typ":"JWT"}`
	ctx := context.Background()
	if cl, err := c.VerifyIDToken(ctx, mint(t, rs, claims())); err != nil || cl.Sub != "1234" {
		t.Fatalf("valid token: %+v %v", cl, err)
	}
	bare := claims()
	bare["iss"] = "accounts.google.com"
	if _, err := c.VerifyIDToken(ctx, mint(t, rs, bare)); err != nil {
		t.Errorf("bare issuer: %v", err)
	}
	mod := func(k string, v any) map[string]any {
		c := claims()
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	for name, tok := range map[string]string{
		"ES256":          mint(t, `{"alg":"ES256","kid":"ec"}`, claims()),
		"HS256":          mint(t, `{"alg":"HS256","kid":"rsa"}`, claims()),
		"crit":           mint(t, `{"alg":"RS256","kid":"rsa","crit":["x"]}`, claims()),
		"wrong aud":      mint(t, rs, mod("aud", "other.apps.googleusercontent.com")),
		"aud array":      mint(t, rs, mod("aud", []string{testClientID})),
		"wrong iss":      mint(t, rs, mod("iss", "https://accounts.google.com/")),
		"expired":        mint(t, rs, mod("exp", time.Now().Unix()-1)),
		"no iat":         mint(t, rs, mod("iat", nil)),
		"no sub":         mint(t, rs, mod("sub", nil)),
		"sub not string": mint(t, rs, mod("sub", 1234)),
	} {
		if _, err := c.VerifyIDToken(ctx, tok); !errors.Is(err, jwks.ErrInvalid) && !errors.Is(err, jwks.ErrUnknownKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExchange(t *testing.T) {
	ctx := context.Background()
	var got url.Values
	ok := func(body string) roundTrip {
		return func(r *http.Request) *http.Response {
			if r.Method != http.MethodPost || r.URL.String() != TokenURL || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				return reply(404, "")
			}
			b, _ := io.ReadAll(r.Body)
			got, _ = url.ParseQuery(string(b))
			return reply(200, body)
		}
	}
	tok, err := client(ok(`{"id_token":"i","access_token":"a","refresh_token":"r","scope":"openid `+PhoneScope+`"}`), "s").
		Exchange(ctx, "the-code", "https://login.example")
	if err != nil || tok.IDToken != "i" || tok.AccessToken != "a" || !tok.PhoneScope {
		t.Fatalf("%+v %v", tok, err)
	}
	want := url.Values{"code": {"the-code"}, "client_id": {testClientID}, "client_secret": {"s"},
		"redirect_uri": {"https://login.example"}, "grant_type": {"authorization_code"}}
	if got.Encode() != want.Encode() {
		t.Errorf("form %v", got)
	}
	if tok, _ := client(ok(`{"id_token":"i","access_token":"a","scope":"openid"}`), "s").Exchange(ctx, "c", "https://x"); tok.PhoneScope {
		t.Error("phone scope reported without it")
	}

	for name, rt := range map[string]roundTrip{
		"error status":    func(*http.Request) *http.Response { return reply(400, `{"error":"invalid_grant"}`) },
		"no id_token":     ok(`{"access_token":"a"}`),
		"no access_token": ok(`{"id_token":"i"}`),
		"not json":        ok(`<html>`),
		"redirect":        func(*http.Request) *http.Response { return reply(302, "", "Location", "https://evil.example/") },
		"oversize":        ok(`{"id_token":"i","access_token":"a","pad":"` + strings.Repeat("a", maxBody) + `"}`),
	} {
		if _, err := client(rt, "s").Exchange(ctx, "c", "https://x"); err != ErrCode {
			t.Errorf("%s: %v", name, err)
		}
	}
	n := 0
	redirect := func(*http.Request) *http.Response { n++; return reply(307, "", "Location", "https://evil.example/") }
	if _, err := client(redirect, "s").Exchange(ctx, "c", "https://x"); err != ErrCode || n != 1 {
		t.Errorf("redirect followed: %v, %d requests", err, n)
	}
	called := false
	if _, err := client(func(*http.Request) *http.Response { called = true; return reply(200, "") }, "").
		Exchange(ctx, "c", "https://x"); err != ErrNoSecret || called {
		t.Errorf("no secret: %v, request sent %v", err, called)
	}
}

func TestPrimaryPhone(t *testing.T) {
	ctx := context.Background()
	people := func(body string) roundTrip {
		return func(r *http.Request) *http.Response {
			if r.Method != http.MethodGet || r.URL.String() != PeopleURL || r.Header.Get("Authorization") != "Bearer at" {
				return reply(401, "")
			}
			return reply(200, body)
		}
	}
	p, err := client(people(`{"phoneNumbers":[
		{"canonicalForm":"+15550000001","metadata":{"verified":true,"source":{"id":"1"}}},
		{"canonicalForm":"+15550000002","metadata":{"primary":true,"source":{"id":"1"}}}]}`), "s").PrimaryPhone(ctx, "at")
	if err != nil || p == nil || p.CanonicalForm != "+15550000002" || p.Verified || p.SourceID != "1" {
		t.Errorf("primary: %+v %v", p, err)
	}
	if p, err := client(people(`{"resourceName":"people/1"}`), "s").PrimaryPhone(ctx, "at"); p != nil || err != nil {
		t.Errorf("no numbers: %+v %v", p, err)
	}
	if _, err := client(people(`{}`), "s").PrimaryPhone(ctx, "other"); err != ErrPeople {
		t.Errorf("error status: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	var token string
	rt := func(r *http.Request) *http.Response {
		b, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(b))
		token = v.Get("token")
		if r.Method != http.MethodPost || r.URL.String() != RevokeURL {
			return reply(404, "")
		}
		return reply(200, "")
	}
	if err := client(rt, "s").Revoke(context.Background(), "at"); err != nil || token != "at" {
		t.Errorf("%v %q", err, token)
	}
	if err := client(func(*http.Request) *http.Response { return reply(400, "") }, "s").Revoke(context.Background(), "at"); err != ErrRevoke {
		t.Error(err)
	}
}

func TestRedirectURIOK(t *testing.T) {
	for s, want := range map[string]bool{
		"https://guestack-test.pages.dev": true,
		"https://login.example:8443":      true,
		"https://login.example/":          false,
		"https://login.example/x":         false,
		"https://login.example?":          false,
		"https://login.example?a=1":       false,
		"https://login.example#":          false,
		"https://login.example#a":         false,
		"https://u@login.example":         false,
		"https://login.example:":          false,
		"https://login.example:x":         false,
		"http://login.example":            false,
		"https://":                        false,
		"login.example":                   false,
		"postmessage":                     false,
		"":                                false,
	} {
		if RedirectURIOK(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

func TestProductionFetcherURL(t *testing.T) {
	if NewFetcher().URL() != JWKSURL {
		t.Error("fetcher URL is not the constant")
	}
}
