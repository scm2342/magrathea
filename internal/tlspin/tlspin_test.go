package tlspin

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func server(t *testing.T) (*httptest.Server, []byte) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, pin, err := Certificate(key, "nod_test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	s.TLS = ServerConfig(cert)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, pin
}

func get(s *httptest.Server, pins [][]byte) error {
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: ClientConfig(pins)}}
	resp, err := c.Get(s.URL)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func TestPins(t *testing.T) {
	s, pin := server(t)
	other := make([]byte, 32)
	if err := get(s, [][]byte{other, pin}); err != nil {
		t.Errorf("matching pin: %v", err)
	}
	if err := get(s, [][]byte{other}); !errors.Is(err, ErrPin) {
		t.Errorf("wrong pin: %v", err)
	}
	if err := get(s, nil); !errors.Is(err, ErrPin) {
		t.Errorf("no pin: %v", err)
	}
}

// TestPinResumedSession (S-21, release 0.25.2): the pin is also checked for a resumed TLS session. With
// VerifyPeerCertificate, a client with a session cache resumed without the check.
func TestPinResumedSession(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cert, pin, err := Certificate(key, "node", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { // the ticket comes after the handshake, with the first data
				_, _ = c.Write([]byte("x"))
				c.Close()
			}()
		}
	}()
	cache := tls.NewLRUClientSessionCache(4)
	dial := func(pins [][]byte) (bool, error) {
		cfg := ClientConfig(pins)
		cfg.ClientSessionCache = cache
		c, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		if err != nil {
			return false, err
		}
		defer c.Close()
		_, _ = c.Read(make([]byte, 1))
		return c.ConnectionState().DidResume, nil
	}
	if _, err := dial([][]byte{pin}); err != nil {
		t.Fatalf("the first connection: %v", err)
	}
	if resumed, err := dial([][]byte{pin}); err != nil || !resumed {
		t.Fatalf("the second connection resumes: %v %v", resumed, err)
	}
	other := make([]byte, len(pin))
	if _, err := dial([][]byte{other}); err == nil {
		t.Error("a resumed session without a matching pin is accepted")
	}
}
