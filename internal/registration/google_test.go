//go:build dev

package registration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hylswind/guestack-server/internal/devkeys"
	"github.com/hylswind/guestack-server/internal/google/devgoogle"
	"github.com/hylswind/guestack-server/internal/jose"
)

const origin = "https://login.example"

func primaryVerified(phone string) []devgoogle.PhoneNumber {
	return []devgoogle.PhoneNumber{{CanonicalForm: phone, Primary: true, Verified: true}}
}

// TestGoogleRules runs every Google rule against the dev stand-in, and
// checks that each request that got past the exchange was revoked.
func TestGoogleRules(t *testing.T) {
	f := newFixture(t)
	standin := devgoogle.New()
	f.svc.google = standin.Client(devkeys.GoogleClientSecret)
	u, other := newUser(), newUser()
	sub := "1234567890"
	sc := func(fn func(*devgoogle.Scenario)) string {
		s := devgoogle.Scenario{Sub: sub, PhoneNumbers: primaryVerified("+15550001234")}
		if fn != nil {
			fn(&s)
		}
		return devgoogle.Code(s)
	}
	good := sc(nil)
	req := func(user, code, redirect, pop string) json.RawMessage {
		k := u
		if user == "other" {
			k = other
		}
		jwk, _ := jose.NewP256JWK(&k.PublicKey)
		if pop == "" {
			pop = popFor(k, code)
		}
		raw, _ := json.Marshal(map[string]any{"provider": "google", "code": code, "redirect_uri": redirect, "jwk": jwk, "pop": pop})
		return raw
	}
	cases := []struct {
		name    string
		params  json.RawMessage
		want    Code
		revoked bool
	}{
		{"missing redirect_uri", json.RawMessage(`{"provider":"google","code":"c","jwk":{},"pop":"p"}`), BadRequest, false},
		{"telegram member", json.RawMessage(strings.Replace(string(req("", good, origin, "")), `"code"`, `"id_token":"x","code"`, 1)), BadRequest, false},
		{"code not a string", json.RawMessage(strings.Replace(string(req("", good, origin, "")), `"code":"`+good+`"`, `"code":1`, 1)), BadRequest, false},
		{"redirect_uri with a path", req("", good, origin+"/", ""), BadRequest, false},
		{"redirect_uri http", req("", good, "http://login.example", ""), BadRequest, false},
		{"private jwk", json.RawMessage(strings.Replace(string(req("", good, origin, "")), `"kty":"EC"`, `"kty":"EC","d":"AA"`, 1)), BadRequest, false},
		{"pop over another code", req("", good, origin, popFor(u, sc(func(s *devgoogle.Scenario) { s.Sub = "2" }))), PopInvalid, false},
		{"pop by another key", req("", good, origin, popFor(other, good)), PopInvalid, false},
		{"exchange refused", req("", "not-a-code", origin, ""), CodeInvalid, false},
		{"iat before epoch", req("", sc(func(s *devgoogle.Scenario) { s.Iat, s.Exp = f.window.Start-1, time.Now().Unix()+3600 }), origin, ""), EpochNotActive, true},
		{"iat at epoch end", req("", sc(func(s *devgoogle.Scenario) { s.Iat, s.Exp = f.window.End, time.Now().Unix()+3600 }), origin, ""), EpochNotActive, true},
		{"id_token expired", req("", sc(func(s *devgoogle.Scenario) { s.Iat, s.Exp = time.Now().Unix()-10, time.Now().Unix()-1 }), origin, ""), IDTokenInvalid, true},
		{"phone scope refused", req("", sc(func(s *devgoogle.Scenario) { s.NoPhoneScope = true }), origin, ""), PhoneNotShared, true},
		{"no numbers", req("", sc(func(s *devgoogle.Scenario) { s.PhoneNumbers = nil }), origin, ""), PhoneNotShared, true},
		{"no primary number", req("", sc(func(s *devgoogle.Scenario) { s.PhoneNumbers[0].Primary = false }), origin, ""), PhoneNotShared, true},
		{"primary not verified, another verified", req("", sc(func(s *devgoogle.Scenario) {
			s.PhoneNumbers = []devgoogle.PhoneNumber{{CanonicalForm: "+15550009999", Verified: true}, {CanonicalForm: "+15550001234", Primary: true}}
		}), origin, ""), PhoneNotVerified, true},
		{"source is another account", req("", sc(func(s *devgoogle.Scenario) { s.PhoneNumbers[0].SourceID = "999" }), origin, ""), IDTokenInvalid, true},
		{"no canonical form", req("", sc(func(s *devgoogle.Scenario) { s.PhoneNumbers[0].CanonicalForm = "" }), origin, ""), PhoneNotShared, true},
		{"malformed canonical form", req("", sc(func(s *devgoogle.Scenario) { s.PhoneNumbers[0].CanonicalForm = "+1 555 000 1234" }), origin, ""), PhoneNotShared, true},
		{"anonymous number", req("", sc(func(s *devgoogle.Scenario) { s.PhoneNumbers[0].CanonicalForm = "+888012345678" }), origin, ""), PhoneNotAllowed, true},
		{"revocation fails", req("", sc(func(s *devgoogle.Scenario) { s.RevokeFails = true }), origin, ""), OK, false},
		{"ok", req("", good, origin, ""), OK, true},
	}
	for _, c := range cases {
		before := standin.Revocations()
		id, code := f.svc.Register(context.Background(), c.params)
		if code != c.want || (code == OK) != (id != "") {
			t.Errorf("%s: got %q (identity %d bytes), want %q", c.name, code, len(id), c.want)
		}
		if revoked := standin.Revocations() > before; revoked != c.revoked {
			t.Errorf("%s: revoked %v, want %v", c.name, revoked, c.revoked)
		}
	}
}

// The same number gives the same guest ID through Telegram and Google.
func TestSameGuestIDAcrossProviders(t *testing.T) {
	f := newFixture(t)
	f.svc.google = devgoogle.New().Client(devkeys.GoogleClientSecret)
	subOf := func(identity string, code Code) string {
		t.Helper()
		if code != OK {
			t.Fatal(code)
		}
		ct, _ := jose.ParseCompact(identity)
		var p struct {
			Sub string `json:"sub"`
		}
		json.Unmarshal(ct.Payload, &p)
		return p.Sub
	}
	u := newUser()
	c := baseClaims(u)
	c["phone_number"] = "886912345678"
	tg := subOf(f.svc.Register(context.Background(), params(u, tok{claims: c}.mint(), "")))

	gc := devgoogle.Code(devgoogle.Scenario{Sub: "1", PhoneNumbers: primaryVerified("+886912345678")})
	jwk, _ := jose.NewP256JWK(&u.PublicKey)
	raw, _ := json.Marshal(map[string]any{"provider": "google", "code": gc, "redirect_uri": origin, "jwk": jwk, "pop": popFor(u, gc)})
	if g := subOf(f.svc.Register(context.Background(), raw)); g != tg {
		t.Errorf("telegram %s, google %s", tg, g)
	}
}
