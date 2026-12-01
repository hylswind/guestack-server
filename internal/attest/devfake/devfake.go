//go:build dev

// Package devfake emits attestation documents in the real NitroTPM format,
// signed under the throwaway dev root of internal/devkeys, with fixed dev
// PCRs. The login page verifies them with its normal code path, given the
// dev root hash and dev PCRs in a test copy of its constants block.
package devfake

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"

	"github.com/hylswind/guestack-server/internal/attest"
	"github.com/hylswind/guestack-server/internal/devkeys"
)

// LeafValidity is the dev leaf certificate lifetime.
const LeafValidity = 3 * time.Hour

// Provider is the dev attestation provider.
type Provider struct {
	root, inter *x509.Certificate
	interKey    *ecdsa.PrivateKey
	pcrs        map[int][]byte
	now         func() time.Time
}

// New returns a dev provider.
func New() *Provider {
	root, _ := devkeys.NitroRoot()
	inter, interKey := devkeys.NitroIntermediate()
	return &Provider{root: root, inter: inter, interKey: interKey, pcrs: devkeys.PCRs(), now: time.Now}
}

// Document implements attest.Provider.
func (p *Provider) Document(_ context.Context, userData []byte) ([]byte, error) {
	now := p.now()
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, attest.ErrUnavailable
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "guestack-dev-attestation-leaf", Organization: []string{"Guestack dev"}},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(LeafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, p.inter, &leafKey.PublicKey, p.interKey)
	if err != nil {
		return nil, attest.ErrUnavailable
	}

	// Encoded as a real instance encodes it: an indefinite-length payload
	// map with the keys in this order, in an untagged COSE_Sign1.
	pl, err := indefiniteMap(
		"module_id", devkeys.Marker,
		"digest", "SHA384",
		"timestamp", uint64(now.UnixMilli()),
		"nitrotpm_pcrs", p.pcrs,
		"certificate", leafDER,
		"cabundle", [][]byte{p.root.Raw, p.inter.Raw}, // root first
		"public_key", nil,
		"user_data", userData,
		"nonce", nil,
	)
	if err != nil {
		return nil, attest.ErrUnavailable
	}
	prot, err := encMode.Marshal(map[int]int{1: -35}) // ES384
	if err != nil {
		return nil, attest.ErrUnavailable
	}

	// Sig_structure = ["Signature1", protected, external_aad, payload]
	toBeSigned, err := encMode.Marshal([]any{"Signature1", prot, []byte{}, pl})
	if err != nil {
		return nil, attest.ErrUnavailable
	}
	digest := sha512.Sum384(toBeSigned)
	r, s, err := ecdsa.Sign(rand.Reader, leafKey, digest[:])
	if err != nil {
		return nil, attest.ErrUnavailable
	}
	sig := make([]byte, 96)
	r.FillBytes(sig[:48])
	s.FillBytes(sig[48:])

	doc, err := encMode.Marshal([]any{prot, map[int]any{}, pl, sig})
	if err != nil {
		return nil, attest.ErrUnavailable
	}
	return doc, nil
}
