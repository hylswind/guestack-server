//go:build dev

package devfake

import (
	"bytes"

	"github.com/fxamacker/cbor/v2"
)

// CBOR comes from fxamacker/cbor, a maintained RFC 8949 library, rather than
// a hand-written encoder. It is linked into the dev build only: production
// never builds CBOR. Map keys are sorted in core deterministic order, so the
// PCR map always comes out the same way.
var encMode = func() cbor.EncMode {
	em, err := cbor.EncOptions{Sort: cbor.SortCoreDeterministic}.EncMode()
	if err != nil {
		panic(err)
	}
	return em
}()

// indefiniteMap encodes key, value, key, value… as an indefinite-length map,
// keeping the given order, as a real instance encodes the payload.
func indefiniteMap(pairs ...any) ([]byte, error) {
	var buf bytes.Buffer
	enc := encMode.NewEncoder(&buf)
	if err := enc.StartIndefiniteMap(); err != nil {
		return nil, err
	}
	for _, v := range pairs {
		if err := enc.Encode(v); err != nil {
			return nil, err
		}
	}
	if err := enc.EndIndefinite(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
