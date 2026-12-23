package agent

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/hostnet"
	"github.com/scm2342/magrathea/internal/nebulalog"
)

// TestDebugGrantGenerator (S-467, SR-2026-12-22): in a session of an admin under a debug grant whose text has the
// generator version 1 (accepted before the text named them), the agent gives no local networks and no DNS servers of
// the place (the object host, the local network of an overlap) and no lines of Nebula. A grant of the version 2 and a
// session that the user turned on give them.
func TestDebugGrantGenerator(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	dir := t.TempDir()
	report := &hostnet.Report{Underlay: hostnet.Underlay{Networks: []string{"192.168.1.0/24"},
		DNS: []hostnet.UnderlayDNS{{Server: "192.168.1.1"}}},
		Overlaps: []hostnet.Overlap{{Route: "192.168.0.0/16", Network: "192.168.1.0/24", Path: hostnet.PathUnderlay}}}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		Now: func() time.Time { return now }, HostNetwork: func() *hostnet.Report { return report }})
	if err := os.WriteFile(filepath.Join(dir, nebulalog.FileName),
		[]byte("time=1 level=INFO msg=\"Handshake message received\" udpAddr=203.0.113.7:4242\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	a.log.Info("a line of the agent")
	ms := now.UnixMilli()
	scopes := []string{"logs", "network", "state"}
	session := func(generator uint32) {
		a.state = &State{DeviceID: "dev_1", Debug: DebugState{AdminMs: ms, AdminSeenMs: ms,
			Grant: &DebugGrant{DocumentID: "doc_1", MaxSessionMs: time.Hour.Milliseconds(), Scopes: scopes,
				PauseMs: time.Hour.Milliseconds(), AcceptedMs: ms, Generator: generator}}}
		a.debug.admin = adminSession{untilMs: ms + time.Hour.Milliseconds(), scopes: scopes, admin: "alice", startMs: ms}
	}
	query := func(scope string) string {
		t.Helper()
		b, err := a.debugData(t.Context(), &apiv1.DebugQueryInfo{Id: "dq_1", Scope: scope})
		if err != nil {
			t.Fatalf("%s: %v", scope, err)
		}
		return string(b)
	}
	check := func(name string, full bool) {
		t.Helper()
		network, logs, state := query("network"), query("logs"), query("state")
		if got := strings.Contains(network, `"host"`); got != full {
			t.Errorf("%s: the scope network has the object host: %v, want %v\n%s", name, got, full, network)
		}
		if got := strings.Contains(logs, "203.0.113.7"); got != full || !strings.Contains(logs, "a line of the agent") {
			t.Errorf("%s: the scope logs has the lines of Nebula: %v, want %v\n%s", name, got, full, logs)
		}
		if got := strings.Contains(state, "192.168.1.0/24"); got != full || !strings.Contains(state, "192.168.0.0/16") {
			t.Errorf("%s: the scope state has the local network of an overlap: %v, want %v\n%s", name, got, full, state)
		}
	}

	session(0) // a grant accepted on 0.51: agent.json has no generator
	check("a grant without a generator", false)
	session(1)
	check("a grant of the generator version 1", false)
	session(2)
	check("a grant of the generator version 2", true)

	// A session that the user turned on: the user read the current question.
	session(1)
	a.state.Debug.UntilMs, a.state.Debug.Scopes = ms+time.Hour.Milliseconds(), scopes
	check("a session of the user", true)
}

// TestDebugGrantGeneratorRing (S-467): on Android the lines of Nebula are in the ring of the platform
// (LogRing.NebulaHandler); a session under a grant of the version 1 does not give them, the version 2 does.
func TestDebugGrantGeneratorRing(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	dir := t.TempDir()
	ring := NewLogRing()
	log := slog.New(ring.Handler(slog.DiscardHandler))
	slog.New(ring.NebulaHandler(slog.DiscardHandler)).Info("Handshake message received", "udpAddr", "203.0.113.7:4242")
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: log, LogRing: ring, DeadMan: -1,
		Now: func() time.Time { return now }})
	a.log.Info("a line of the agent")
	ms := now.UnixMilli()
	for gen, want := range map[uint32]bool{1: false, 2: true} {
		a.state = &State{DeviceID: "dev_1", Debug: DebugState{AdminMs: ms, AdminSeenMs: ms,
			Grant: &DebugGrant{DocumentID: "doc_1", MaxSessionMs: time.Hour.Milliseconds(), Scopes: []string{"logs"},
				PauseMs: time.Hour.Milliseconds(), AcceptedMs: ms, Generator: gen}}}
		a.debug.admin = adminSession{untilMs: ms + time.Hour.Milliseconds(), scopes: []string{"logs"}, admin: "alice",
			startMs: ms}
		b, err := a.debugData(t.Context(), &apiv1.DebugQueryInfo{Id: "dq_1", Scope: "logs"})
		if err != nil || strings.Contains(string(b), "203.0.113.7") != want || !strings.Contains(string(b), "a line of the agent") {
			t.Fatalf("generator %d: %q %v", gen, b, err)
		}
	}
	if !strings.Contains(ring.Text(slog.LevelInfo, 1<<20), "203.0.113.7") {
		t.Fatal("Share the logs has no lines of Nebula")
	}
}

// TestDebugGrantHistory (plan 65 step b): the scope network has the history of the new tunnels, and the scope
// metrics the histogram of the connect times, only in a session of the user or under a debug grant of the generator
// version 3 (its text names them); a grant of the version 2 does not give them.
func TestDebugGrantHistory(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	dir := t.TempDir()
	conns := []connstat.Connect{{TimeMs: now.UnixMilli() - 1000, Peer: "10.42.0.7", Name: "nas", DurationMs: 2300,
		Path: connstat.PathRelay, Tries: 4, Cause: connstat.CausePacket}}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		Now: func() time.Time { return now }, Registry: prometheus.NewRegistry(),
		Connects: func() []connstat.Connect { return conns }})
	ms := now.UnixMilli()
	scopes := []string{"metrics", "network"}
	session := func(generator uint32) {
		a.state = &State{DeviceID: "dev_1", Debug: DebugState{AdminMs: ms, AdminSeenMs: ms,
			Grant: &DebugGrant{DocumentID: "doc_1", MaxSessionMs: time.Hour.Milliseconds(), Scopes: scopes,
				PauseMs: time.Hour.Milliseconds(), AcceptedMs: ms, Generator: generator}}}
		a.debug.admin = adminSession{untilMs: ms + time.Hour.Milliseconds(), scopes: scopes, admin: "alice", startMs: ms}
		if generator >= 3 { // question 561: the statement of the voters
			a.debug.admin.stmt = &signv1.AdminSessionStatement{StartMs: ms, UntilMs: ms + time.Hour.Milliseconds(),
				Scopes: scopes, TimeMs: ms}
		}
	}
	check := func(name string, want bool) {
		t.Helper()
		for scope, mark := range map[string]string{"network": "\"connects\": [\n    {\n      \"time_ms\"",
			"metrics": `magrathea_connect_seconds_bucket{path="relay",le="5"} 1`} {
			b, err := a.debugData(t.Context(), &apiv1.DebugQueryInfo{Id: "dq_1", Scope: scope})
			if err != nil {
				t.Fatalf("%s: %s: %v", name, scope, err)
			}
			if got := strings.Contains(string(b), mark); got != want {
				t.Errorf("%s: the scope %s has %s: %v, want %v\n%s", name, scope, mark, got, want, b)
			}
		}
	}
	session(2)
	check("a grant of the generator version 2", false)
	session(3)
	check("a grant of the generator version 3", true)
	session(2)
	a.state.Debug.UntilMs, a.state.Debug.Scopes = ms+time.Hour.Milliseconds(), scopes
	check("a session of the user", true)
}
