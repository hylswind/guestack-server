// Package secret holds S, the per-process key that derives guest IDs. S is
// generated from crypto/rand at start, lives only in memory, and is never
// exposed: the package offers only GuestID.
package secret

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"uuid"
)

const guestIDLabel = "guestack/guest-id/v1\x00"

// Secret holds S. Its String and GoString methods return a fixed placeholder
// so that S cannot be printed by accident.
type Secret struct {
	key [32]byte
}

// New draws S from crypto/rand.
func New() *Secret {
	s := new(Secret)
	rand.Read(s.key[:]) // never returns an error; crashes the program instead
	return s
}

// GuestID derives the guest ID of a normalised phone number ("+" then digits).
func (s *Secret) GuestID(phone string) string { return guestID(s.key[:], phone) }

func (s *Secret) String() string   { return "secret.Secret" }
func (s *Secret) GoString() string { return "secret.Secret" }

// guestID: h = HMAC-SHA256(S, label ‖ phone); b = h[0:16]; set UUID version 8
// and the RFC 9562 variant; format 8-4-4-4-12 lowercase. The standard
// library's uuid package formats the result; it has no constructor for
// version 8, whose bits are application-defined, so they are set here.
func guestID(key []byte, phone string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(guestIDLabel))
	mac.Write([]byte(phone))
	var b uuid.UUID
	copy(b[:], mac.Sum(nil))
	setUUIDv8Bits(&b)
	return b.String()
}

func setUUIDv8Bits(b *uuid.UUID) {
	b[6] = (b[6] & 0x0f) | 0x80 // version 8
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 9562 variant
}
