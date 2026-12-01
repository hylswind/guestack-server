package phone

import (
	"testing"

	"github.com/hylswind/guestack-server/internal/vectors"
)

type phoneVectors struct {
	Description      string      `json:"description"`
	RejectedPrefixes []string    `json:"rejected_prefixes"`
	Cases            []phoneCase `json:"cases"`
}

// phoneCase is one input: Telegram's phone_number claim, or the
// canonicalForm of the Google number registration chose.
type phoneCase struct {
	Provider      string  `json:"provider"`
	PhoneNumber   *string `json:"phone_number,omitempty"`
	CanonicalForm *string `json:"canonical_form,omitempty"`
	Phone         string  `json:"phone,omitempty"`
	Error         string  `json:"error,omitempty"`
}

var telegramInputs = []string{
	"447700900456", "+447700900456", "15550001234", "886912345678", "12345", "123456789012345",
	"888012345678", "+888012345678", "88812345", "8880", // too short: malformed, not policy
	"", "+", "1234", "1234567890123456", "++15550001234", "+1 555 000 1234",
	"+1-555-0001234", "１５５５０００１２３４", "1555000123a", " 15550001234", "15550001234\n",
}

// Google's canonicalForm is E.164. "+886912345678" gives the same phone, and
// so the same guest ID, as Telegram's "886912345678".
var googleInputs = []string{
	"+886912345678", "+447700900456", "+15550001234", "+888012345678", "", "+1 555 000 1234", "+1-555-0001234",
}

// malformedCode is the registration error for an input that does not
// normalise.
var malformedCode = map[string]string{"telegram": "id_token_invalid", "google": "phone_not_shared"}

// result maps an input to its expected registration outcome.
func result(provider, in string) phoneCase {
	c := phoneCase{Provider: provider}
	if provider == "telegram" {
		c.PhoneNumber = &in
	} else {
		c.CanonicalForm = &in
	}
	n, err := Normalize(in)
	switch {
	case err != nil:
		c.Error = malformedCode[provider]
	case Check(n) != nil:
		c.Phone, c.Error = n, "phone_not_allowed"
	default:
		c.Phone = n
	}
	return c
}

func (c phoneCase) input() string {
	if c.PhoneNumber != nil {
		return *c.PhoneNumber
	}
	if c.CanonicalForm != nil {
		return *c.CanonicalForm
	}
	return "\x00missing"
}

func TestVectors(t *testing.T) {
	if vectors.Update() {
		v := phoneVectors{
			Description: "Normalisation of the phone number from the login provider and the compile-time phone policy. " +
				"Input: Telegram's phone_number claim, or the canonicalForm of the Google number registration chose. " +
				"phone: normalised value used for the guest ID; the same phone gives the same guest ID whichever provider it came from. " +
				"error: the registration error code.",
			RejectedPrefixes: rejectedPrefixes[:],
		}
		for _, in := range telegramInputs {
			v.Cases = append(v.Cases, result("telegram", in))
		}
		for _, in := range googleInputs {
			v.Cases = append(v.Cases, result("google", in))
		}
		vectors.Write(t, "phone.json", v)
	}
	var v phoneVectors
	vectors.Load(t, "phone.json", &v)
	if len(v.RejectedPrefixes) != len(rejectedPrefixes) {
		t.Fatal("rejected prefixes differ")
	}
	for i, p := range v.RejectedPrefixes {
		if p != rejectedPrefixes[i] {
			t.Fatal("rejected prefixes differ")
		}
	}
	providers := map[string]bool{}
	for _, c := range v.Cases {
		if (c.Provider == "telegram") != (c.PhoneNumber != nil) || (c.Provider == "google") != (c.CanonicalForm != nil) {
			t.Fatalf("case %+v: input does not match provider", c)
		}
		providers[c.Provider] = true
		got := result(c.Provider, c.input())
		if got.Phone != c.Phone || got.Error != c.Error {
			t.Errorf("%s %q: got %+v want %+v", c.Provider, c.input(), got, c)
		}
	}
	if !providers["telegram"] || !providers["google"] {
		t.Error("vectors do not cover both providers")
	}
}

func TestByHand(t *testing.T) {
	if n, err := Normalize("447700900456"); err != nil || n != "+447700900456" {
		t.Error(n, err)
	}
	if n, _ := Normalize("+888012345678"); Check(n) != ErrNotAllowed {
		t.Error("+888 accepted")
	}
	if _, err := Normalize("+1 555"); err != ErrMalformed {
		t.Error("space accepted")
	}
}
