//go:build dev

package devclient

import (
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// CBOR comes from fxamacker/cbor, a maintained RFC 8949 library, rather than
// a hand-written decoder. It is linked into the dev build only. Its defaults
// accept indefinite-length maps and arrays, which real NitroTPM documents
// use, and decode into any as: unsigned → uint64, negative → int64, byte
// string → []byte, text → string, map → map[any]any, tag → cbor.Tag.

var errCBOR = errors.New("cbor: malformed")

// Decode decodes exactly one item.
func Decode(b []byte) (any, error) {
	var v any
	if cbor.Unmarshal(b, &v) != nil {
		return nil, errCBOR
	}
	return v, nil
}

// sigStructure encodes the COSE Sig_structure
// ["Signature1", protected, empty bstr, payload].
func sigStructure(prot, payload []byte) ([]byte, error) {
	return cbor.Marshal([]any{"Signature1", prot, []byte{}, payload})
}
