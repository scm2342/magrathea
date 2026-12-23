package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/tlspin"
)

type staticPeers map[string][2]string // id -> pin, address

func (p staticPeers) NodeOfPin(pin []byte) (string, bool) {
	for id, v := range p {
		if v[0] == string(pin) {
			return id, true
		}
	}
	return "", false
}
func (p staticPeers) Pin(id string) ([]byte, bool) { v, ok := p[id]; return []byte(v[0]), ok }
func (p staticPeers) Addresses(id string) []string { return []string{p[id][1]} }
func (p staticPeers) IsVoter(id string) bool       { return !strings.HasPrefix(id, "nv_") }

func node(t *testing.T, p staticPeers, id string) (*Mux, tls.Certificate) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cert, pin, err := tlspin.Certificate(key, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if p != nil {
		p[id] = [2]string{string(pin), l.Addr().String()}
	}
	m := Listen(l, tlspin.ServerConfig(cert), p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { m.Close() })
	return m, cert
}

// TestMux: the API and the cluster protocols on one port; only nodes of the manifest for the cluster protocols;
// forwarding returns the result of the leader.
func TestMux(t *testing.T) {
	p := staticPeers{}
	m1, _ := node(t, p, "nod_1")
	_, cert2 := node(t, p, "nod_2")
	api := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "api "+r.Proto)
	})}
	go func() { _ = m1.ServeHTTP(api) }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m1.ServeForward(ctx, func(_ context.Context, entry []byte) Result { return Result{Index: uint64(len(entry)), Reason: "junk"} })

	// The API without a client certificate, with HTTP/1.1 and HTTP/2 (the clients of Magrathea use HTTP/2).
	for _, h2 := range []bool{false, true} {
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tlspin.ClientConfig([][]byte{[]byte(p["nod_1"][0])}),
			ForceAttemptHTTP2: h2}}
		resp, err := cl.Get("https://" + p["nod_1"][1] + "/")
		if err != nil {
			t.Fatalf("http2 %v: %v", h2, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if want := map[bool]string{false: "api HTTP/1.1", true: "api HTTP/2.0"}[h2]; string(b) != want {
			t.Errorf("api: %q, want %q", b, want)
		}
	}
	// Forwarding from nod_2.
	d := &Dialer{Cert: cert2, Peers: p}
	r, err := d.Forward(ctx, "nod_1", []byte("12345"))
	if err != nil || r.Index != 5 || r.Reason != "junk" {
		t.Fatalf("forward: %+v %v", r, err)
	}
	// A key that is not in the manifest: the connection closes.
	stranger := staticPeers{"nod_1": p["nod_1"]}
	_, sc := node(t, nil, "evil")
	if _, err := (&Dialer{Cert: sc, Peers: stranger}).Forward(ctx, "nod_1", []byte("x")); err == nil {
		t.Error("forward with a key that is not in the manifest")
	}
	// A node that pins another key for nod_1: the dial fails.
	wrong := staticPeers{"nod_1": {p["nod_2"][0], p["nod_1"][1]}}
	if _, err := (&Dialer{Cert: cert2, Peers: wrong}).Dial(ctx, "nod_1", ALPNRaft); err == nil {
		t.Error("dial with a wrong pin")
	}
}

// TestRaftOnlyFromVoters (ADR-0042, F16): a non-voter of the manifest can not open a Raft connection; a voter can.
func TestRaftOnlyFromVoters(t *testing.T) {
	p := staticPeers{}
	m1, _ := node(t, p, "nod_1")
	_, voter := node(t, p, "nod_2")
	_, nonvoter := node(t, p, "nv_3")
	ctx := context.Background()
	accepted := make(chan net.Conn, 2)
	go func() {
		sl := m1.StreamLayer(&Dialer{Peers: p})
		for {
			c, err := sl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for _, c := range []struct {
		cert tls.Certificate
		ok   bool
	}{{nonvoter, false}, {voter, true}} {
		conn, err := (&Dialer{Cert: c.cert, Peers: p}).Dial(ctx, "nod_1", ALPNRaft)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte("x"))
		select {
		case a := <-accepted:
			a.Close()
			if !c.ok {
				t.Error("a Raft connection of a non-voter was accepted")
			}
		case <-time.After(2 * time.Second):
			if c.ok {
				t.Error("the Raft connection of a voter was not accepted")
			}
		}
		conn.Close()
	}
}

// TestForwardReport (plan 65 §3.6): a node of the manifest sends an anonymous report to the leader; the leader answers
// whether it took it; a node outside the manifest can not send one.
func TestForwardReport(t *testing.T) {
	p := staticPeers{}
	m1, _ := node(t, p, "nod_1")
	_, cert2 := node(t, p, "nod_2")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m1.ServeReport(ctx, func(body []byte) bool { return string(body) == "report" })
	d := &Dialer{Cert: cert2, Peers: p}
	if err := d.ForwardReport(ctx, "nod_1", []byte("report")); err != nil {
		t.Fatalf("a report: %v", err)
	}
	if err := d.ForwardReport(ctx, "nod_1", []byte("other")); err == nil {
		t.Error("a report that the leader did not take")
	}
	if err := d.ForwardReport(ctx, "nod_1", make([]byte, maxReportFrame+1)); err == nil {
		t.Error("a report over the size")
	}
	_, sc := node(t, nil, "evil")
	if err := (&Dialer{Cert: sc, Peers: staticPeers{"nod_1": p["nod_1"]}}).ForwardReport(ctx, "nod_1", []byte("report")); err == nil {
		t.Error("a report of a key that is not in the manifest")
	}
}
