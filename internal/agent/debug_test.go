package agent

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/nebulactl"
)

// TestLogRing (release 0.17): the ring keeps the newest lines; tail filters the level and limits the size.
func TestLogRing(t *testing.T) {
	r := &logRing{}
	log := slog.New(newRingHandler(slog.DiscardHandler, r))
	for i := range logRingLines + 10 {
		log.Info("line", "n", i)
	}
	log.Debug("a debug line")
	log.Warn("a warning")
	all := string(r.tail(slog.LevelDebug, debugAnswerMax))
	lines := strings.Split(strings.TrimSpace(all), "\n")
	if len(lines) != logRingLines || strings.Contains(all, "n=9 ") || !strings.Contains(lines[0], "n=12") {
		t.Fatalf("%d lines, first %q", len(lines), lines[0])
	}
	if !strings.Contains(all, "a debug line") || strings.Contains(string(r.tail(slog.LevelInfo, debugAnswerMax)), "a debug line") {
		t.Error("the level filter")
	}
	if got := string(r.tail(slog.LevelWarn, debugAnswerMax)); strings.Count(got, "\n") != 1 || !strings.Contains(got, "a warning") {
		t.Errorf("warn: %q", got)
	}
	small := r.tail(slog.LevelDebug, 200)
	if len(small) > 200 || !strings.Contains(string(small), "a warning") {
		t.Errorf("the size limit: %d bytes %q", len(small), small)
	}
	// The attributes of a derived logger are in the ring too.
	log.With("component", "dns").Info("x")
	if got := string(r.tail(slog.LevelInfo, 100)); !strings.Contains(got, "component=dns") {
		t.Errorf("with: %q", got)
	}
}

// TestDebugConsent (S-01): the agent answers a query only with a current local consent: a session of its user for
// the scope and the time (and MCP for a query of an MCP session), or the consent for the sessions of an admin (a
// service device). A node that is not honest can not get data without it.
func TestDebugConsent(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	a := newAgent(t.TempDir(), func() time.Time { return now })
	a.state = &State{DeviceID: "dev_1"}
	q := func(scope, origin string) *apiv1.DebugQueryInfo {
		return &apiv1.DebugQueryInfo{Id: "dq_1", Scope: scope, Origin: origin}
	}
	refused := func(name string, info *apiv1.DebugQueryInfo) {
		t.Helper()
		if _, err := a.debugData(t.Context(), info); err == nil {
			t.Errorf("%s: answered", name)
		}
	}
	answered := func(name string, info *apiv1.DebugQueryInfo) {
		t.Helper()
		if _, err := a.debugData(t.Context(), info); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// No session: no answer (the node says that a session is open).
	a.debug.serverUntil = now.Add(time.Hour).UnixMilli()
	refused("no local session", q("state", ""))
	// A session of the user: its scopes, its time; MCP only with the consent.
	a.state.Debug = DebugState{UntilMs: now.Add(time.Hour).UnixMilli(), Scopes: []string{"state"}}
	answered("the scope of the session", q("state", ""))
	refused("another scope", q("logs", ""))
	refused("an MCP session", q("state", "claude"))
	a.state.Debug.MCP = true
	answered("an MCP session with the consent", q("state", "claude"))
	// An expired session.
	a.state.Debug.UntilMs = now.Add(-time.Second).UnixMilli()
	refused("an expired session", q("state", ""))
	// The consent for the sessions of an admin (a service device): all scopes; MCP only with mcp-always.
	a.state.Debug = DebugState{Service: true}
	answered("a service device", q("logs", ""))
	refused("a service device, MCP", q("state", "claude"))
	a.state.Debug.MCPAlways = true
	answered("a service device, MCP always", q("state", "claude"))
}

// TestLocalTunnels (plan 34, level 1): the path of each tunnel, the relay by the name of its server node.
func TestLocalTunnels(t *testing.T) {
	node := nebulactl.Tunnel{VpnAddrs: []string{"10.87.0.1"}, CurrentRemote: "192.0.2.1:4242", RelaysThroughMe: []string{"10.87.0.9"},
		Cert: &nebulactl.TunnelCert{}}
	node.Cert.Details.Name = "nod_1"
	nas := nebulactl.Tunnel{VpnAddrs: []string{"10.87.0.9"}, RelaysToMe: []string{"10.87.0.1"}}
	out := LocalTunnels([]nebulactl.Tunnel{node, nas}, map[string]string{"nod_1": "n1"})
	if out[0].GetName() != "n1" || out[0].GetPath() != "direct" || out[0].GetUnderlayAddress() != "192.0.2.1:4242" || out[0].GetRelayedPeers() != 1 {
		t.Errorf("the node: %v", out[0])
	}
	if out[1].GetPath() != "relay" || len(out[1].GetRelays()) != 1 || out[1].GetRelays()[0] != "n1" || out[1].GetUnderlayAddress() != "" {
		t.Errorf("the device through the relay: %v", out[1])
	}
}
