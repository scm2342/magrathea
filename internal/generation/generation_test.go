package generation

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/scm2342/magrathea/internal/testplatform"
	"go.yaml.in/yaml/v3"
)

func TestWriteRollbackPrune(t *testing.T) {
	s := Store{Base: t.TempDir()}
	if _, err := s.Current(); !errors.Is(err, ErrNone) {
		t.Fatalf("Current of an empty store: %v", err)
	}
	for i := 1; i <= 5; i++ {
		n, err := s.Write(map[string][]byte{"nebula.yml": {byte('0' + i)}})
		if err != nil || n != i {
			t.Fatalf("Write %d: %d, %v", i, n, err)
		}
		if b, err := s.Read("nebula.yml"); err != nil || string(b) != string(rune('0'+i)) {
			t.Fatalf("Read after Write %d: %q, %v", i, b, err)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(s.Base, "generations"))
	if len(entries) != 3 {
		t.Errorf("%d generations kept, want 3", len(entries))
	}
	if n, err := s.Rollback(); err != nil || n != 4 {
		t.Fatalf("Rollback: %d, %v", n, err)
	}
	if b, _ := s.Read("nebula.yml"); string(b) != "4" {
		t.Errorf("after rollback: %q", b)
	}
	if p, _ := s.target("previous"); p != 5 {
		t.Errorf("previous after rollback: %d", p)
	}
	// The next generation gets a new number, also after a rollback.
	if n, err := s.Write(map[string][]byte{"nebula.yml": []byte("6")}); err != nil || n != 6 {
		t.Errorf("Write after rollback: %d, %v", n, err)
	}
	if _, err := s.Write(map[string][]byte{"../x": nil}); err == nil {
		t.Error("file name with a slash accepted")
	}
}

func TestComplete(t *testing.T) {
	out, err := Complete([]byte("pki:\n  disconnect_invalid: true\nfirewall:\n  inbound: []\n"), Local{
		CA: "/s/current/ca.crt", Cert: "/s/current/host.crt", Key: "/s/keys/nebula.key", ControlSocket: "/run/x.sock",
		ControlGroup: "magrathea", TunDev: "mg0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"disconnect_invalid: true", "ca: /s/current/ca.crt", "cert: /s/current/host.crt",
		"key: /s/keys/nebula.key", "socket: /run/x.sock", "group: magrathea", "dev: mg0", "inbound: []"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("without %q:\n%s", want, out)
		}
	}
	if _, err := Complete([]byte("- a list, not a map\n"), Local{}); err == nil {
		t.Error("bad YAML accepted")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	if err := WriteFileAtomic(p, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o600) {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
}

// TestConcurrentWriters: two writers at the same time never make a generation with files of both (an agent that
// starts during a join; plans/18).
func TestConcurrentWriters(t *testing.T) {
	for i := 0; i < 50; i++ {
		s := Store{Base: t.TempDir()}
		var wg sync.WaitGroup
		for _, w := range []string{"a", "b"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				files := map[string][]byte{}
				for _, f := range []string{"host.crt", "nebula.yml", "bundle.pb", "ca.crt"} {
					files[f] = []byte(w)
				}
				_, _ = s.Write(files) // one of them can fail
			}()
		}
		wg.Wait()
		var first string
		for _, f := range []string{"host.crt", "nebula.yml", "bundle.pb", "ca.crt"} {
			b, err := s.Read(f)
			if err != nil {
				t.Fatal(err)
			}
			if first == "" {
				first = string(b)
			} else if string(b) != first {
				t.Fatalf("run %d: current has files of both writers", i)
			}
		}
	}
}

// TestWriteFileAtomicConcurrent: two writers of the same file at the same time (the loop of the agent and its
// socket save agent.json): each write is complete, none fails (a failure of check: a shared temporary file).
func TestWriteFileAtomicConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 64 {
		wg.Go(func() {
			if err := WriteFileAtomic(path, []byte(strings.Repeat(string(rune('a'+i%26)), 4096)), 0o640); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) != 4096 || strings.Count(string(b), string(b[:1])) != 4096 {
		t.Errorf("content of %d bytes, %v", len(b), err)
	}
	if left, _ := filepath.Glob(path + ".*"); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// TestCompleteNoRelays (ADR-0051): the client setting relay.use off: the device does not use the relays, and others
// do not reach it through them.
func TestCompleteNoRelays(t *testing.T) {
	server := []byte("relay:\n  relays:\n    - 10.87.0.1\n  use_relays: true\n")
	l := Local{CA: "/c", Cert: "/h", Key: "/k", ControlSocket: "/s"}
	out, err := Complete(server, l)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "use_relays: true") || !strings.Contains(string(out), "10.87.0.1") {
		t.Fatalf("relays of the server missing:\n%s", out)
	}
	l.NoRelays = true
	if out, err = Complete(server, l); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "use_relays: false") || strings.Contains(string(out), "10.87.0.1") {
		t.Errorf("relay.use off:\n%s", out)
	}
	// Without a relay section of the server: the device does not use relays either (Nebula's default is true).
	if out, err = Complete([]byte("listen:\n  host: '[::]'\n"), l); err != nil || !strings.Contains(string(out), "use_relays: false") {
		t.Errorf("relay.use off without relays: %v\n%s", err, out)
	}
}

// TestCompleteRouteMetric (plan 31, question 169): the unsafe routes that the kernel gets have a high metric, so that
// the route of a local network with the same prefix stays and wins; a forced route has none (it replaces the local
// route); a route that is not installed (the exit node) gets none.
func TestCompleteRouteMetric(t *testing.T) {
	server := []byte("tun:\n  unsafe_routes:\n    - route: 192.168.2.0/24\n      via:\n        - gateway: 10.87.0.17\n          weight: 1\n" +
		"    - route: 10.20.0.0/16\n      via:\n        - gateway: 10.87.0.17\n          weight: 1\n")
	l := Local{CA: "/c", Cert: "/h", Key: "/k", ControlSocket: "/s", Forced: []string{"10.20.0.0/16"},
		Additional: []Route{{Route: "172.16.0.0/12", Via: "10.87.0.18"}},
		Exit:       &ExitRoute{IP4: "10.87.0.18", Mark: 7}}
	out, err := Complete(server, l)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Tun struct {
			UnsafeRoutes []map[string]any `yaml:"unsafe_routes"`
		} `yaml:"tun"`
	}
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"192.168.2.0/24": RouteMetric, "10.20.0.0/16": nil, "172.16.0.0/12": RouteMetric,
		"0.0.0.0/0": nil}
	for _, r := range cfg.Tun.UnsafeRoutes {
		route := r["route"].(string)
		w, ok := want[route]
		if !ok {
			continue
		}
		if r["metric"] != w {
			t.Errorf("%s: metric %v, want %v", route, r["metric"], w)
		}
		delete(want, route)
	}
	if len(want) != 0 {
		t.Errorf("routes missing: %v\n%s", want, out)
	}
}

// TestCompleteListen (plan 31, question 167): a fixed listen port and the advertised addresses of a device behind a
// port forward.
func TestCompleteListen(t *testing.T) {
	server := []byte("listen:\n  host: '[::]'\n  port: 0\nlighthouse:\n  am_lighthouse: false\n")
	out, err := Complete(server, Local{CA: "/c", Cert: "/h", Key: "/k", ControlSocket: "/s", ListenPort: 4243,
		Advertise: []string{"203.0.113.7:4243"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"port: 4243", "advertise_addrs:\n        - 203.0.113.7:4243"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("without %q:\n%s", want, out)
		}
	}
	if out, _ := Complete(server, Local{CA: "/c"}); strings.Contains(string(out), "advertise") || !strings.Contains(string(out), "port: 0") {
		t.Errorf("without the settings:\n%s", out)
	}
}

// TestCompletePunchy (release 0.28, plan 36, ADR-0060): punch and respond are on by default, so that a direct path
// opens through the stateful firewall of the peer; the client setting punchy off removes them.
func TestCompletePunchy(t *testing.T) {
	l := Local{CA: "/c", Cert: "/h", Key: "/k", ControlSocket: "/s"}
	out, err := Complete([]byte("listen:\n  host: '[::]'\n"), l)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "punchy:\n    delay: 0s\n    punch: true\n    respond: true\n") {
		t.Fatalf("punchy is not on:\n%s", out)
	}
	l.NoPunchy = true
	if out, err = Complete([]byte("listen:\n  host: '[::]'\n"), l); err != nil || strings.Contains(string(out), "punch: true") {
		t.Errorf("punchy off: %v\n%s", err, out)
	}
	// S-34 (SR-2026-12-02): the configuration of the node has punch and respond on; off turns them off.
	server := []byte("listen:\n  host: '[::]'\npunchy:\n  punch: true\n  respond: true\n")
	if out, err = Complete(server, l); err != nil || strings.Contains(string(out), "punch: true") ||
		strings.Contains(string(out), "respond: true") {
		t.Errorf("punchy off with the configuration of the node: %v\n%s", err, out)
	}
}

// TestCompleteCapture (plan 75 step c): a running capture gives the key magrathea.capture; else it is not there.
func TestCompleteCapture(t *testing.T) {
	l := Local{CA: "/c/ca.crt", Cert: "/c/host.crt", Key: "/k/host.key", ControlSocket: "/run/n.sock"}
	out, err := Complete([]byte("listen:\n  host: '[::]'\n"), l)
	if err != nil || strings.Contains(string(out), "magrathea:") {
		t.Fatalf("without a capture: %v\n%s", err, out)
	}
	l.Capture, l.LogLevel = true, "debug"
	if out, err = Complete([]byte("listen:\n  host: '[::]'\n"), l); err != nil ||
		!strings.Contains(string(out), "magrathea:\n    capture: true\n") || !strings.Contains(string(out), "level: debug") {
		t.Fatalf("with a capture: %v\n%s", err, out)
	}
}
