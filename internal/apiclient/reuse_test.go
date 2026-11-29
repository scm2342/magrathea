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

// TestPinnedReuse (found by the VM test gui with the limits of S-04): the frontends make a client for each call; the
// clients with the same pins share one transport, so they reuse the connection (else each call leaves an idle
// connection on the node for up to 90 s, and a GUI reaches the limit of the open connections of its address).
func TestPinnedReuse(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cert, pin, err := tlspin.Certificate(key, "nod_1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = tlspin.ServerConfig(cert)
	srv.TLS.NextProtos = []string{"h2", "http/1.1"}
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	for range 5 {
		c := &http.Client{Transport: Pinned([][]byte{pin})}
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("5 calls with new clients made %d connections, want 1", n)
	}
}
