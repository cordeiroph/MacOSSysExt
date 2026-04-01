// Package certpin provides SPKI-based certificate pinning helpers for TLS.
//
// A pin is the SHA-256 hash of the certificate's SubjectPublicKeyInfo (SPKI)
// DER encoding — the same algorithm used by HTTP Public Key Pinning (RFC 7469).
// Pinning the SPKI (public key) rather than the full certificate means the
// pin survives certificate renewal as long as the key pair stays the same.
package certpin

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// LoadPin reads the first PEM certificate block from certPath and returns its
// SPKI SHA-256 pin.
func LoadPin(certPath string) ([32]byte, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return [32]byte{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return [32]byte{}, fmt.Errorf("certpin: no PEM block in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return [32]byte{}, fmt.Errorf("certpin: parse %s: %w", certPath, err)
	}
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo), nil
}

// Verifier returns a tls.Config.VerifyPeerCertificate callback that rejects
// any connection whose leaf certificate SPKI SHA-256 does not match expected.
// It is compatible with both client-side and server-side TLS configs.
//
// rawCerts[0] is always the leaf (end-entity) certificate, so expected must be
// the SPKI pin of the leaf — not an intermediate CA or root. Pinning a CA cert
// would silently accept any leaf issued by that CA rather than a specific cert.
func Verifier(expected [32]byte) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("certpin: no certificate presented")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("certpin: parse peer certificate: %w", err)
		}
		if sha256.Sum256(cert.RawSubjectPublicKeyInfo) != expected {
			return fmt.Errorf("certpin: SPKI pin mismatch — certificate not trusted")
		}
		return nil
	}
}
