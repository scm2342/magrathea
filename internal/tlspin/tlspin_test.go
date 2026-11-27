package tlspin

import (
	"crypto/ed25519"
	"crypto/rand"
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
