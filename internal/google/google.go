// Package google turns a Google authorization code into a phone number: it
// exchanges the code, verifies the id_token against Google's JWKS, reads the
// account's primary phone number from the People API, and revokes the grant.
//
// Every endpoint and the client ID are compile-time constants and part of the
// measured image. The client secret is the one value that is not: the
// operator created it, and it is read once at startup. A wrong secret only
// makes the exchange fail; it cannot redirect it.
//
// Nothing here returns, logs or keeps Google's answers beyond what
// registration needs: the refresh token is never decoded, and the name and
// picture claims are never read.
package google

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/hylswind/guestack-server/internal/jwks"
	"github.com/hylswind/guestack-server/internal/safelog"
)

// Compile-time endpoints.
const (
	// Issuer is the "iss" Google documents; issuerBare is its other
	// documented form.
	Issuer     = "https://accounts.google.com"
	issuerBare = "accounts.google.com"
	JWKSURL    = "https://www.googleapis.com/oauth2/v3/certs"
	TokenURL   = "https://oauth2.googleapis.com/token"
	PeopleURL  = "https://people.googleapis.com/v1/people/me?personFields=phoneNumbers"
	RevokeURL  = "https://oauth2.googleapis.com/revoke"
	// PhoneScope must be among the granted scopes. A user can untick it on
	// Google's consent screen.
	PhoneScope = "https://www.googleapis.com/auth/user.phonenumbers.read"
)

// Fixed errors; none carries data from Google or the user.
var (
	// ErrNoSecret: the client secret could not be read at startup (→ internal).
	ErrNoSecret = errors.New("google: client secret unavailable")
	// ErrCode: the code exchange failed for any reason (→ code_invalid).
	ErrCode = errors.New("google: code exchange failed")
	// ErrPeople: the People API lookup failed (→ internal).
	ErrPeople = errors.New("google: phone lookup failed")
	// ErrRevoke: the revocation failed (counted, otherwise ignored).
	ErrRevoke = errors.New("google: revocation failed")
)

const (
	callTimeout = 10 * time.Second
	maxBody     = 64 << 10
)

// NewHTTPClient returns the client for the token, People and revocation
// endpoints. It follows no redirect: these are fixed API endpoints, and a
// redirect would carry the code, the secret or a token elsewhere.
func NewHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:   callTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewFetcher returns the production key set: Google's JWKS from JWKSURL.
func NewFetcher() *jwks.Fetcher {
	return jwks.NewFetcher(JWKSURL, safelog.GoogleJWKSOK, safelog.GoogleJWKSErr)
}

// Client performs Google login for one client ID.
type Client struct {
	http     *http.Client
	keys     jwks.KeySet
	clientID string
	secret   string
	now      func() time.Time
}

// New returns a Client. secret is empty when it could not be read; every
// login then fails with ErrNoSecret.
func New(httpClient *http.Client, keys jwks.KeySet, clientID, secret string) *Client {
	return &Client{http: httpClient, keys: keys, clientID: clientID, secret: secret, now: time.Now}
}

// Tokens is what registration uses from the token response. The refresh
// token is not a field, so it is never decoded.
type Tokens struct {
	IDToken     string
	AccessToken string
	// PhoneScope reports whether PhoneScope was granted.
	PhoneScope bool
}

// Exchange trades an authorization code for tokens. It returns ErrNoSecret or
// ErrCode.
func (c *Client) Exchange(ctx context.Context, code, redirectURI string) (*Tokens, error) {
	if c.secret == "" {
		return nil, ErrNoSecret
	}
	form := url.Values{
		"code":          {code},
		"client_id":     {c.clientID},
		"client_secret": {c.secret},
		"redirect_uri":  {redirectURI},
		"grant_type":    {"authorization_code"},
	}
	body, ok := c.do(ctx, http.MethodPost, TokenURL, form, "")
	if !ok {
		return nil, ErrCode
	}
	var r struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	if json.Unmarshal(body, &r) != nil || r.IDToken == "" || r.AccessToken == "" {
		return nil, ErrCode
	}
	t := &Tokens{IDToken: r.IDToken, AccessToken: r.AccessToken}
	for _, s := range strings.Fields(r.Scope) {
		if s == PhoneScope {
			t.PhoneScope = true
		}
	}
	return t, nil
}

// Claims are the id_token claims registration uses. No other claim is read.
type Claims struct {
	Sub string
	Iat int64
}

// VerifyIDToken checks the signature (RS256 only), iss, aud and exp. Returns
// jwks.ErrInvalid, jwks.ErrUnknownKey, or jwks.ErrUnavailable.
func (c *Client) VerifyIDToken(ctx context.Context, token string) (*Claims, error) {
	payload, err := jwks.Verify(ctx, c.keys, token, gojose.RS256)
	if err != nil {
		return nil, err
	}
	var cl struct {
		Iss string `json:"iss"`
		Aud string `json:"aud"`
		Exp *int64 `json:"exp"`
		Iat *int64 `json:"iat"`
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &cl) != nil || (cl.Iss != Issuer && cl.Iss != issuerBare) || cl.Aud != c.clientID ||
		cl.Exp == nil || cl.Iat == nil || cl.Sub == "" || c.now().Unix() >= *cl.Exp {
		return nil, jwks.ErrInvalid
	}
	return &Claims{Sub: cl.Sub, Iat: *cl.Iat}, nil
}

// Phone is the account's primary phone number entry.
type Phone struct {
	Verified      bool
	SourceID      string
	CanonicalForm string // empty if Google gave none
}

// PrimaryPhone returns the first entry marked primary, or nil if there is
// none. It returns ErrPeople if the lookup fails.
func (c *Client) PrimaryPhone(ctx context.Context, accessToken string) (*Phone, error) {
	body, ok := c.do(ctx, http.MethodGet, PeopleURL, nil, accessToken)
	if !ok {
		return nil, ErrPeople
	}
	var r struct {
		PhoneNumbers []struct {
			CanonicalForm string `json:"canonicalForm"`
			Metadata      struct {
				Primary  bool `json:"primary"`
				Verified bool `json:"verified"`
				Source   struct {
					ID string `json:"id"`
				} `json:"source"`
			} `json:"metadata"`
		} `json:"phoneNumbers"`
	}
	if json.Unmarshal(body, &r) != nil {
		return nil, ErrPeople
	}
	for _, p := range r.PhoneNumbers {
		if p.Metadata.Primary {
			return &Phone{Verified: p.Metadata.Verified, SourceID: p.Metadata.Source.ID, CanonicalForm: p.CanonicalForm}, nil
		}
	}
	return nil, nil
}

// Revoke revokes the grant behind accessToken, which also invalidates its
// refresh token. It returns ErrRevoke on any failure.
func (c *Client) Revoke(ctx context.Context, accessToken string) error {
	if _, ok := c.do(ctx, http.MethodPost, RevokeURL, url.Values{"token": {accessToken}}, ""); !ok {
		return ErrRevoke
	}
	return nil
}

// do sends one request and returns the body of a 200 response. Errors carry
// no detail: Google's error bodies are never read.
func (c *Client) do(ctx context.Context, method, target string, form url.Values, bearer string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, false
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(b) > maxBody {
		return nil, false
	}
	return b, true
}

// RedirectURIOK reports whether s is a bare https: origin: scheme, host and
// an optional port, with no userinfo, path, query or fragment.
func RedirectURIOK(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	// Anything after the authority (a path, even "/", a query or a fragment)
	// makes the string differ from the rebuilt origin.
	return s == "https://"+u.Host
}
