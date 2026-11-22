// Package tlspin makes the TLS identity of a node and checks it with pins (plans/13, plans/16). The TLS certificate
// is self-signed with the Ed25519 node key. A pin is the SHA-256 of the SubjectPublicKeyInfo. The client trusts no
// CA: it accepts a server only if the SPKI hash is one of its pins. Thus, a public web presence is not necessary
// (ADR-0024).
package tlspin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// ErrPin means that the server presented a key without a matching pin.
var ErrPin = errors.New("tlspin: the server key does not match a pin")

// Certificate returns a self-signed TLS certificate for the node key, and its pin. The certificate is valid for 100
// years: the pin, not the validity, is the trust decision.
func Certificate(key ed25519.PrivateKey, name string, now time.Time) (tls.Certificate, []byte, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(100, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pin, err := Pin(key.Public().(ed25519.PublicKey))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin, nil
}

// Pin returns the SHA-256 of the SubjectPublicKeyInfo of an Ed25519 public key.
func Pin(pub ed25519.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return sum[:], nil
}

// ClientConfig returns a TLS client configuration that accepts a server only with one of the pins.
func ClientConfig(pins [][]byte) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The chain is not checked against a CA: the pin is the check (VerifyPeerCertificate).
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return ErrPin
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			for _, p := range pins {
				if bytes.Equal(p, sum[:]) {
					return nil
				}
			}
			return ErrPin
		},
	}
}

// ServerConfig returns the TLS server configuration with the node certificate.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
}
