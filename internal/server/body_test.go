package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/tlspin"
)

// rawAPI opens a TLS connection with HTTP/1.1 to the API of the env.
func (e *env) rawAPI() *tls.Conn {
	e.t.Helper()
	c, err := tls.Dial("tcp", strings.TrimPrefix(e.url, "https://"), tlspin.ClientConfig([][]byte{e.net.TLSPin}))
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

// newLimitedServer serves h with the limits of the API listener.
func newLimitedServer(t *testing.T, h http.Handler, h2 bool) *httptest.Server {
	ts := httptest.NewUnstartedServer(h)
	LimitHTTP(ts.Config)
	ts.EnableHTTP2 = h2
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

// TestSlowBody (S-589): a request whose body does not come ends at the deadline, without credentials, for a signed
// and for an open procedure.
func TestSlowBody(t *testing.T) {
	e := newEnv(t, 0)
	e.srv.bodies.time = 300 * time.Millisecond
	for _, path := range []string{"/magrathea.api.v1.AgentService/Renew", "/magrathea.api.v1.EnrollService/Enroll"} {
		c := e.rawAPI()
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/proto\r\nContent-Length: 1000\r\n\r\nabc", path)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%s: no answer to a slow body: %v", path, err)
		}
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Errorf("%s: %s, want 408", path, resp.Status)
		}
	}
	if e.srv.bodies.underlay.used != 0 {
		t.Errorf("%d bytes of the budget are not free", e.srv.bodies.underlay.used)
	}
}

// TestLongPollAfterBody: the deadline of the body does not end a request that waits after it, with HTTP/1.1 and HTTP/2.
func TestLongPollAfterBody(t *testing.T) {
	e := newEnv(t, 0)
	e.srv.bodies.time = 200 * time.Millisecond
	h := e.srv.limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
			_, _ = io.Copy(w, r.Body)
		}
	}))
	for _, h2 := range []bool{false, true} {
		ts := newLimitedServer(t, h, h2)
		resp, err := ts.Client().Post(ts.URL, "text/plain", strings.NewReader("hello"))
		if err != nil {
			t.Fatalf("http2 %v: %v", h2, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(b) != "hello" || (resp.ProtoMajor == 2) != h2 {
			t.Errorf("http2 %v: %q %v %s", h2, b, err, resp.Proto)
		}
	}
}

// TestBudget (S-589): one source can not use the budget of the others; at the limit of all sources, a request waits,
// and gets the bytes that become free, or is refused after its wait.
func TestBudget(t *testing.T) {
	b := newBudget(100, 60)
	if err := b.take("a", 60, 0); err != nil {
		t.Fatal(err)
	}
	if err := b.take("a", 1, time.Minute); !errors.Is(err, errOverload) {
		t.Fatalf("a source above its part: %v", err) // at once, not after a minute
	}
	if err := b.take("b", 40, 0); err != nil {
		t.Fatalf("a second source gets nothing: %v", err)
	}
	if err := b.take("c", 1, 50*time.Millisecond); !errors.Is(err, errOverload) {
		t.Fatalf("above the limit of all sources: %v", err)
	}
	got := make(chan error, 1)
	go func() { got <- b.take("c", 10, 5*time.Second) }()
	time.Sleep(50 * time.Millisecond)
	b.give("b", 40)
	if err := <-got; err != nil {
		t.Fatalf("the bytes that became free: %v", err)
	}
	b.give("a", 60)
	b.give("c", 10)
	if b.used != 0 || len(b.sources) != 0 || b.waiters != 0 {
		t.Errorf("after all: %d bytes, %v, %d waiters", b.used, b.sources, b.waiters)
	}
}

// TestBodyOverload (S-589): above the budget, a request gets HTTP 503, and the claimed length alone reserves nothing.
func TestBodyOverload(t *testing.T) {
	e := newEnv(t, 0)
	e.srv.bodies.wait = 50 * time.Millisecond
	e.srv.bodies.underlay = newBudget(64<<10, 32<<10)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tlspin.ClientConfig([][]byte{e.net.TLSPin})}}
	post := func(n int) int {
		resp, err := cl.Post(e.url+"/magrathea.api.v1.AgentService/Renew", "application/proto", strings.NewReader(strings.Repeat("x", n)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post(100 << 10); c != http.StatusServiceUnavailable {
		t.Errorf("a body above the budget: %d, want 503", c)
	}
	if c := post(100); c != http.StatusUnauthorized {
		t.Errorf("a small request after it: %d, want 401", c)
	}
	if n := e.srv.bodies.underlay.used; n != 0 {
		t.Errorf("%d bytes of the budget are not free", n)
	}
}

// TestRefusedLog (S-590): a client without credentials can not write long or many lines into the journal.
func TestRefusedLog(t *testing.T) {
	e := newEnv(t, 0)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tlspin.ClientConfig([][]byte{e.net.TLSPin})}}
	before := e.logBuf.Len()
	for range 20 {
		resp, err := cl.Post(e.url+"/magrathea.api.v1.AgentService/"+strings.Repeat("a", 60<<10), "application/proto", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	lines := strings.TrimSpace(e.logBuf.String()[before:])
	if len(lines) > 1024 {
		t.Errorf("20 refused requests with a path of 60 KiB: %d bytes of log", len(lines))
	}
	if n := strings.Count(lines, "request refused"); n != 1 {
		t.Errorf("%d log lines for 20 refused requests, want 1:\n%.2000s", n, lines)
	}
}

// TestLimitHTTP (S-589, S-590): the limits of the listener.
func TestLimitHTTP(t *testing.T) {
	ts := newLimitedServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), false)
	req, _ := http.NewRequest("GET", ts.URL, nil)
	req.Header.Set("X-Long", strings.Repeat("a", 100<<10))
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Errorf("headers of 100 KiB: %s, want 431", resp.Status)
	}
}

// TestBudgetManySources (S-608): 16 sources, which use all connections of the internet (internal/cluster/limits.go),
// can not hold the budget of the bodies; one source has room for the largest request.
func TestBudgetManySources(t *testing.T) {
	b := newBodies()
	for i := range 16 {
		for b.underlay.take(fmt.Sprint(i), requestCost, 0) == nil {
		}
	}
	if err := b.underlay.take("other", requestCost, 0); err != nil {
		t.Errorf("a request of another source: %v", err)
	}
	if err := b.overlay.take("one", maxRequestBody+maxHeaderBytes+requestCost, 0); err != nil {
		t.Errorf("the largest request: %v", err)
	}
}

// TestInOverlay: the addresses of the overlay have their own limits.
func TestInOverlay(t *testing.T) {
	e := newEnv(t, 0)
	n, err := e.srv.network(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for a, want := range map[string]bool{n.cidr4.Addr().Next().String(): true, "::ffff:" + n.cidr4.Addr().Next().String(): true,
		n.cidr6.Addr().Next().String(): true, "192.0.2.1": false, "2001:db8::1": false} {
		if got := e.srv.InOverlay(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
}
