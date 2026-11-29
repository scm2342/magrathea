package apiclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/tlspin"
)

// TestCloseIdle (found by the VM test gui with the limits of S-04): a frontend makes a client for each call and closes
// its idle connections at the end (through SigningTransport); else each call leaves a connection on the node for up
// to 90 s, and a GUI reaches the limit of the open connections of its address. (A transport for all calls of the
// process made dials of the agent hang: it is not the fix.)
func TestCloseIdle(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cert, pin, err := tlspin.Certificate(key, "nod_1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var open atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = tlspin.ServerConfig(cert)
	srv.TLS.NextProtos = []string{"h2", "http/1.1"}
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	for range 5 {
		c := &http.Client{Transport: &SigningTransport{Base: Pinned([][]byte{pin}),
			Header: func(string, string, [32]byte) (string, error) { return "x", nil }}}
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		c.CloseIdleConnections()
	}
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Errorf("%d connections stay open after 5 calls that closed their idle connections", n)
	}
}
