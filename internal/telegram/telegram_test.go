package telegram

import (
	"testing"

	"github.com/hylswind/guestack-server/internal/jwks"
)

func TestProductionFetcherURL(t *testing.T) {
	if NewFetcher().URL() != JWKSURL {
		t.Error("fetcher URL is not the constant")
	}
}

func TestAudArray(t *testing.T) {
	v := NewVerifier(jwks.StaticKeys{}, 7)
	for raw, want := range map[string]bool{`"7"`: true, `["7"]`: true, `["7","8"]`: false, `7`: false, `"8"`: false, `[]`: false} {
		if v.audOK([]byte(raw)) != want {
			t.Errorf("aud %s", raw)
		}
	}
}
