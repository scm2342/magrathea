package tlspin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestChain (ADR-0048): a client that announces the check of the chain gets a short-lived TLS key signed by the
// identity key; the pin stays the SPKI hash of the identity key. A client without the announcement gets the
// self-signed certificate of the identity key, as before.
func TestChain(t *testing.T) {
	_, identity, _ := ed25519.GenerateKey(rand.Reader)
	id := &Identity{Key: identity, Name: "nod_test", Now: time.Now}
	pin, err := Pin(identity.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	// Without fixed certificates (httptest would add one): the configuration of the identity selects them.
	cfg := id.ServerConfig()
	cfg.NextProtos = []string{"h2", "http/1.1"}
	s.Listener = tls.NewListener(s.Listener, cfg)
	s.Start()
	defer s.Close()
	url := "https://" + s.Listener.Addr().String()
	served := func(cfg *tls.Config) ([]*x509.Certificate, error) {
		var got []*x509.Certificate
		cfg = cfg.Clone()
		inner := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			got = cs.PeerCertificates
			if inner != nil {
				return inner(cs)
			}
			return nil
		}
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
		resp, err := c.Get(url)
		if err == nil {
			resp.Body.Close()
		}
		return got, err
	}
	spki := func(c *x509.Certificate) []byte {
		h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		return h[:]
	}

	chain, err := served(ClientConfig([][]byte{pin}))
	if err != nil {
		t.Fatalf("a new client: %v", err)
	}
	if len(chain) != 2 || bytes.Equal(spki(chain[0]), pin) || !bytes.Equal(spki(chain[1]), pin) {
		t.Fatalf("a new client gets %d certificates, the leaf is the identity key: %v", len(chain),
			len(chain) > 0 && bytes.Equal(spki(chain[0]), pin))
	}
	if life := chain[0].NotAfter.Sub(chain[0].NotBefore); life > 8*24*time.Hour {
		t.Errorf("the TLS key lives %v", life)
	}
	// An old client: no ALPN announcement, only the pin of the leaf.
	old := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	legacy, err := served(old)
	if err != nil || len(legacy) != 1 || !bytes.Equal(spki(legacy[0]), pin) {
		t.Fatalf("an old client: %v, %d certificates", err, len(legacy))
	}
	if _, err := served(ClientConfig([][]byte{make([]byte, 32)})); !errors.Is(err, ErrPin) {
		t.Errorf("wrong pin: %v", err)
	}
}

// TestVerifyChain: the links from the leaf to the pinned certificate must verify, and the leaf must be valid now.
func TestVerifyChain(t *testing.T) {
	_, identity, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pin, _ := Pin(identity.Public().(ed25519.PublicKey))
	now := time.Now()
	good, err := (&Identity{Key: identity, Name: "n", Now: func() time.Time { return now }}).chain()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChain(good.Certificate, [][]byte{pin}, now); err != nil {
		t.Fatalf("good chain: %v", err)
	}
	if err := VerifyChain(good.Certificate, [][]byte{pin}, now.Add(8*24*time.Hour)); err == nil {
		t.Error("an expired TLS key")
	}
	// A leaf of another key with the certificate of the identity key: the link does not verify.
	forged, _ := (&Identity{Key: other, Name: "n", Now: func() time.Time { return now }}).chain()
	if err := VerifyChain([][]byte{forged.Certificate[0], good.Certificate[1]}, [][]byte{pin}, now); err == nil {
		t.Error("a forged leaf")
	}
	if err := VerifyChain(good.Certificate, [][]byte{make([]byte, 32)}, now); !errors.Is(err, ErrPin) {
		t.Errorf("no pin: %v", err)
	}
}

// TestChainOverlap (F11c, ADR-0048): after a rotation of the node key, the chain also has the new identity
// certificate signed by the old key: a client with the old pin and a client with the new pin both accept it.
func TestChainOverlap(t *testing.T) {
	_, oldKey, _ := ed25519.GenerateKey(rand.Reader)
	_, newKey, _ := ed25519.GenerateKey(rand.Reader)
	oldPin, _ := Pin(oldKey.Public().(ed25519.PublicKey))
	newPin, _ := Pin(newKey.Public().(ed25519.PublicKey))
	now := time.Now()
	id := &Identity{Key: newKey, Previous: oldKey, Name: "n", Now: func() time.Time { return now }}
	c, err := id.chain()
	if err != nil {
		t.Fatal(err)
	}
	for name, pin := range map[string][]byte{"old": oldPin, "new": newPin} {
		if err := VerifyChain(c.Certificate, [][]byte{pin}, now); err != nil {
			t.Errorf("%s pin: %v", name, err)
		}
	}
	other, _ := Pin(make([]byte, 32))
	if err := VerifyChain(c.Certificate, [][]byte{other}, now); !errors.Is(err, ErrPin) {
		t.Errorf("another pin: %v", err)
	}
	// Without the previous key: the old pin does not match.
	plain, _ := (&Identity{Key: newKey, Name: "n", Now: func() time.Time { return now }}).chain()
	if err := VerifyChain(plain.Certificate, [][]byte{oldPin}, now); !errors.Is(err, ErrPin) {
		t.Errorf("old pin without the overlap: %v", err)
	}
}
