// Package tlspin makes the TLS identity of a node and checks it with pins (plans/13, plans/16). A pin is the SHA-256
// of the SubjectPublicKeyInfo of the identity key of the node (Ed25519). The client trusts no CA: it accepts a server
// only if a certificate of the server has a pinned SPKI hash. Thus, a public web presence is not necessary
// (ADR-0024). From release 0.14 (ADR-0048), the identity key signs a short-lived TLS key: the chain is the leaf of
// the TLS key and the self-signed certificate of the identity key. A client that announces the check of the chain
// (ChainALPN) gets it; another client gets the self-signed certificate of the identity key, as before.
package tlspin

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"
)

// ChainALPN is the ALPN value with which a client announces the check of the chain (ADR-0048). The server does not
// select it; it is only a signal next to h2.
const ChainALPN = "magrathea-tls-chain/1"

// The TLS key (ADR-0048): a new one each day, a leaf of 7 days.
const (
	TLSKeyLifetime = 7 * 24 * time.Hour
	tlsKeyRenew    = 24 * time.Hour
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
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// The issuer of the TLS keys (ADR-0048); a client before release 0.14 checks only the pin.
		BasicConstraintsValid: true, IsCA: true,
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

// ClientConfig returns a TLS client configuration that accepts a server only with one of the pins (VerifyChain).
func ClientConfig(pins [][]byte) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The HTTP/2 transport adds h2; http/1.1 keeps the HTTP/1.1 clients working (a server without ChainALPN
		// needs a protocol of the list).
		NextProtos: []string{"http/1.1", ChainALPN},
		// The chain is not checked against a CA: the pin is the check (VerifyConnection: also for a resumed
		// session, unlike VerifyPeerCertificate; S-21).
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return VerifyChain(RawChain(cs), pins, time.Now())
		},
	}
}

// RawChain returns the certificates of the peer of a connection (the leaf first) in DER.
func RawChain(cs tls.ConnectionState) [][]byte {
	raw := make([][]byte, 0, len(cs.PeerCertificates))
	for _, c := range cs.PeerCertificates {
		raw = append(raw, c.Raw)
	}
	return raw
}

// VerifyChain checks the certificates of a server (the leaf first): a certificate has one of the pins, and each
// certificate before it is signed by the next one and valid at now. A pinned leaf alone is the form before
// release 0.14.
func VerifyChain(raw [][]byte, pins [][]byte, now time.Time) error {
	var certs []*x509.Certificate
	for _, r := range raw {
		c, err := x509.ParseCertificate(r)
		if err != nil {
			return err
		}
		certs = append(certs, c)
	}
	pinned := -1
	for i, c := range certs {
		sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		if slices.ContainsFunc(pins, func(p []byte) bool { return bytes.Equal(p, sum[:]) }) {
			pinned = i
			break
		}
	}
	if pinned < 0 {
		return ErrPin
	}
	for i := 0; i < pinned; i++ {
		c, parent := certs[i], certs[i+1]
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			return errors.New("tlspin: the TLS key of the server is not valid now")
		}
		if err := parent.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
			return fmt.Errorf("tlspin: the TLS key is not signed by the identity key: %w", err)
		}
	}
	return nil
}

// Identity is the TLS identity of a node (ADR-0048): its identity key, and the TLS keys that it signs.
// CertKeys makes the certificates of the identity key (ADR-0048): in the process (LocalKeys), or in the signer
// process that has the keys (ADR-0049).
type CertKeys interface {
	// Self returns the self-signed certificate of the identity key; its PrivateKey signs the TLS handshakes of the
	// clients before release 0.14 and the client certificate between the nodes.
	Self(name string, now time.Time) (tls.Certificate, error)
	// Leaf returns a TLS leaf for the TLS key pub, signed by the identity key, valid from notBefore to notAfter.
	Leaf(pub ed25519.PublicKey, name string, notBefore, notAfter time.Time) ([]byte, error)
	// Cross returns the identity certificate signed by the previous key and the self-signed certificate of the
	// previous key, during the overlap after a rotation (F11c); nil, nil without a previous key.
	Cross(name string, now time.Time) ([]byte, []byte, error)
}

// LocalKeys are CertKeys with the keys in the process.
type LocalKeys struct {
	Key ed25519.PrivateKey
	// Handshake, when set, is the PrivateKey of the self-signed certificate for the TLS handshakes (a signer of
	// only the TLS content, ADR-0049); else Key.
	Handshake crypto.Signer
	// Previous is the node key before a rotation (F11c), during the overlap.
	Previous ed25519.PrivateKey
}

// Self is CertKeys.Self.
func (k LocalKeys) Self(name string, now time.Time) (tls.Certificate, error) {
	c, _, err := Certificate(k.Key, name, now)
	if err == nil && k.Handshake != nil {
		c.PrivateKey = k.Handshake
	}
	return c, err
}

func serialNumber() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// Leaf is CertKeys.Leaf.
func (k LocalKeys) Leaf(pub ed25519.PublicKey, name string, notBefore, notAfter time.Time) ([]byte, error) {
	if notAfter.Sub(notBefore) > TLSKeyLifetime {
		return nil, errors.New("tlspin: a TLS key lives at most 7 days")
	}
	self, err := k.Self(name, notBefore)
	if err != nil {
		return nil, err
	}
	parent, err := x509.ParseCertificate(self.Certificate[0])
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: notBefore,
		NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	return x509.CreateCertificate(rand.Reader, tmpl, parent, pub, k.Key)
}

// Cross is CertKeys.Cross.
func (k LocalKeys) Cross(name string, now time.Time) ([]byte, []byte, error) {
	if k.Previous == nil {
		return nil, nil, nil
	}
	prev, _, err := Certificate(k.Previous, name, now)
	if err != nil {
		return nil, nil, err
	}
	parent, err := x509.ParseCertificate(prev.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(TLSKeyLifetime - time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, k.Key.Public(), k.Previous)
	if err != nil {
		return nil, nil, err
	}
	return der, prev.Certificate[0], nil
}

// Identity is the TLS identity of a node (ADR-0048): the certificates of its identity key (Keys), and the TLS keys
// that it signs. Without Keys, LocalKeys of Key and Previous.
type Identity struct {
	Keys     CertKeys
	Key      ed25519.PrivateKey
	Previous ed25519.PrivateKey
	Name     string
	Now      func() time.Time

	mu     sync.Mutex
	legacy *tls.Certificate // the self-signed certificate of the identity key
	cur    *tls.Certificate // the chain of the current TLS key
	made   time.Time
}

func (i *Identity) now() time.Time {
	if i.Now != nil {
		return i.Now()
	}
	return time.Now()
}

func (i *Identity) keys() CertKeys {
	if i.Keys != nil {
		return i.Keys
	}
	return LocalKeys{Key: i.Key, Previous: i.Previous}
}

func (i *Identity) self() (*tls.Certificate, error) {
	if i.legacy == nil {
		c, err := i.keys().Self(i.Name, i.now())
		if err != nil {
			return nil, err
		}
		i.legacy = &c
	}
	return i.legacy, nil
}

// Legacy returns the self-signed certificate of the identity key (the clients before release 0.14, and the client
// certificate between the nodes).
func (i *Identity) Legacy() (tls.Certificate, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	c, err := i.self()
	if err != nil {
		return tls.Certificate{}, err
	}
	return *c, nil
}

// chain makes a new TLS key and its chain.
func (i *Identity) chain() (*tls.Certificate, error) {
	self, err := i.self()
	if err != nil {
		return nil, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	now := i.now()
	der, err := i.keys().Leaf(pub, i.Name, now.Add(-time.Hour), now.Add(TLSKeyLifetime-time.Hour))
	if err != nil {
		return nil, err
	}
	chain := [][]byte{der, self.Certificate[0]}
	cross, prev, err := i.keys().Cross(i.Name, now)
	if err != nil {
		return nil, err
	}
	if cross != nil {
		chain = [][]byte{der, cross, prev}
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: key}, nil
}

// current returns the chain of the TLS key; a new key each day.
func (i *Identity) current() (*tls.Certificate, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cur == nil || i.now().Sub(i.made) >= tlsKeyRenew {
		c, err := i.chain()
		if err != nil {
			return nil, err
		}
		i.cur, i.made = c, i.now()
	}
	return i.cur, nil
}

// ServerConfig returns the TLS server configuration: the chain for a client with ChainALPN, else the self-signed
// certificate of the identity key.
func (i *Identity) ServerConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if slices.Contains(h.SupportedProtos, ChainALPN) {
				return i.current()
			}
			i.mu.Lock()
			defer i.mu.Unlock()
			return i.self()
		}}
}

// ServerConfig returns the TLS server configuration with the node certificate.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
}
