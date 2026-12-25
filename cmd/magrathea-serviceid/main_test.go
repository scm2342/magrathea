package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// TestLogLimit: at most logBurst lines of one reason in logInterval; the next line gives the number of the lines that
// were left out. The counters always count.
func TestLogLimit(t *testing.T) {
	now := time.Unix(1767225600, 0)
	l := newLogLimit(func() time.Time { return now })
	for i := range logBurst {
		if ok, left := l.allow("clock"); !ok || left != 0 {
			t.Fatalf("line %d: %v %d", i, ok, left)
		}
	}
	for range 3 {
		if ok, _ := l.allow("clock"); ok {
			t.Fatal("a line over the burst")
		}
	}
	if ok, _ := l.allow("replay"); !ok {
		t.Fatal("another reason has its own limit")
	}
	now = now.Add(logInterval)
	if ok, left := l.allow("clock"); !ok || left != 3 {
		t.Fatalf("after the interval: %v %d", ok, left)
	}
}

// fakeBackend is a backend on a loopback port. verify: it verifies the header with the test network and closes the
// connection after an error; else it reads the header without the check of 0xE1 and keeps the connection.
func fakeBackend(t *testing.T, verify bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	v, err := signed.New(signedtest.Policy())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var open []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if verify {
					if _, err := v.ReadHeader(c, c.RemoteAddr().(*net.TCPAddr).AddrPort()); err != nil {
						_ = c.Close()
						return
					}
				} else if raw, err := serviceid.ReadRaw(c); err != nil {
					_ = c.Close()
					return
				} else if _, err := serviceid.ParseValue(raw.Value, serviceid.VersionSigned); err != nil {
					_ = c.Close()
					return
				}
				mu.Lock()
				open = append(open, c)
				mu.Unlock()
			}()
		}
	}()
	return ln.Addr().String()
}

// TestProbe: the probe reports a verifying backend as correct, and a backend that takes 0xE0 without the check of
// 0xE1 as ACCEPTED for each header.
func TestProbe(t *testing.T) {
	for _, verify := range []bool{true, false} {
		var out bytes.Buffer
		code := run([]string{"probe", "-network", signed.TestNetwork, "-service", signedtest.Service, "-wait", "300ms",
			fakeBackend(t, verify)}, &out, &out)
		lines := strings.Count(out.String(), "refused (correct)")
		accepted := strings.Count(out.String(), "ACCEPTED: the backend does not verify")
		switch {
		case verify && (code != 0 || lines != len(probeCases) || accepted != 0):
			t.Errorf("a verifying backend: %d\n%s", code, out.String())
		case !verify && (code != 1 || accepted != len(probeCases)):
			t.Errorf("a backend without the check: %d\n%s", code, out.String())
		}
	}
	var out bytes.Buffer
	if code := run([]string{"probe", "-network", "x", "-service", "s", "127.0.0.1:1"}, &out, &out); code != 2 {
		t.Errorf("a bad fingerprint: %d\n%s", code, out.String())
	}
}

// TestTestheader: testheader writes the chain file, a header for each case and the index; a Verifier with the test
// anchor gives the reason of each case.
func TestTestheader(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "headers")
	var out bytes.Buffer
	if code := run([]string{"testheader", "-out", dir}, &out, &out); code != 0 {
		t.Fatalf("testheader: %d\n%s", code, out.String())
	}
	b, err := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var idx testIndex
	if err := json.Unmarshal(b, &idx); err != nil {
		t.Fatal(err)
	}
	chain, err := os.ReadFile(filepath.Join(dir, idx.Chain))
	if err != nil {
		t.Fatal(err)
	}
	if idx.Network != signed.TestNetwork || idx.Service != signedtest.Service || !idx.TestAnchor ||
		len(idx.Cases) != len(signedtest.Cases(time.Now())) {
		t.Fatalf("the index: %+v", idx)
	}
	v, err := signed.New(signed.Policy{Network: idx.Network, Service: idx.Service, Chain: chain, TestAnchor: true})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]bool{}
	for _, c := range idx.Cases {
		f, err := os.Open(filepath.Join(dir, c.File))
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.ReadHeader(f, netip.MustParseAddrPort(c.Remote))
		_ = f.Close()
		if got := string(signed.ReasonOf(err)); got != c.Reason {
			t.Errorf("%s (%s): %q, want %q", c.Name, c.File, got, c.Reason)
		}
		reasons[c.Reason] = true
		if !strings.Contains(out.String(), c.File) {
			t.Errorf("the output has no line for %s", c.File)
		}
	}
	if len(reasons) < 10 {
		t.Errorf("only the reasons %v", reasons)
	}
	if code := run([]string{"testheader"}, &out, &out); code != 2 {
		t.Errorf("without -out: %d", code)
	}
}

// TestUsage: an unknown command and -h.
func TestUsage(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"nothing"}, &out, &out); code != 2 || !strings.Contains(out.String(), "sidecar") {
		t.Errorf("an unknown command: %d\n%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"sidecar", "-backend", "tcp:x"}, &out, &out); code != 2 {
		t.Errorf("a TCP backend: %d\n%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"version"}, &out, &out); code != 0 || !strings.Contains(out.String(), Version) {
		t.Errorf("version: %d\n%s", code, out.String())
	}
}

// TestDeps (plan 66 §9): the binary in the pod of a backend has no Nebula and no server code: only the standard
// library, protobuf and the packages of the signed header.
func TestDeps(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	cmd := exec.Command(gobin, "list", "-deps", ".")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	allowed := []string{"google.golang.org/protobuf/", "github.com/scm2342/magrathea/gen/magrathea/sign/v1",
		"github.com/scm2342/magrathea/internal/sign", "github.com/scm2342/magrathea/internal/manifest",
		"github.com/scm2342/magrathea/pkg/serviceid", "github.com/scm2342/magrathea/cmd/magrathea-serviceid"}
	for _, p := range strings.Fields(string(out)) {
		first, _, _ := strings.Cut(p, "/")
		if !strings.Contains(first, ".") || strings.HasPrefix(p, "vendor/golang.org/x/") {
			continue // the standard library
		}
		ok := false
		for _, a := range allowed {
			ok = ok || p == a || strings.HasPrefix(p, strings.TrimSuffix(a, "/")+"/")
		}
		if !ok {
			t.Errorf("the dependency %s", p)
		}
	}
}
