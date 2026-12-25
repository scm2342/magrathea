package agent

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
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
	if out[0].GetName() != "n1" || out[0].GetPath() != "direct" || out[0].GetUnderlayAddress() != "192.0.2.1:4242" || out[0].GetRelayedPeers() != 0 {
		// A device is never a relay: the relay entries of Nebula on its tunnel to the node are old (the bug report of
		// 2026-12-25), so the device does not count them.
		t.Errorf("the node: %v", out[0])
	}
	if out[1].GetPath() != "relay" || len(out[1].GetRelays()) != 1 || out[1].GetRelays()[0] != "n1" || out[1].GetUnderlayAddress() != "" {
		t.Errorf("the device through the relay: %v", out[1])
	}
}

// TestDebugOffWithoutNode (S-27, SR-2026-12-02): `debug off` ends the local consent also when the report to the
// node fails.
func TestDebugOffWithoutNode(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if err := a.SetDebug(ctx, &localv1.SetDebugRequest{On: true, ForMs: time.Hour.Milliseconds()}); err != nil {
		t.Fatalf("debug on: %v", err)
	}
	n.stop()
	n.stop = func() {}
	err := a.SetDebug(ctx, &localv1.SetDebugRequest{On: false})
	a.mu.RLock()
	until := a.state.Debug.UntilMs
	a.mu.RUnlock()
	if until > time.Now().UnixMilli() {
		t.Errorf("debug off without a node (%v): the local consent stays until %s", err, time.UnixMilli(until))
	}
	if b := New(Options{Dir: dir, Log: quiet, DeadMan: -1}); b.Load() != nil || b.state.Debug.UntilMs > time.Now().UnixMilli() {
		t.Error("debug off is not in the saved state")
	}
}

// TestDebugTimes (S-28, SR-2026-12-02): the signed session has the time of the node (its replay check), but the local
// end of the consent uses the local clock: a node with a clock offset (its Date header) can not make it longer.
func TestDebugTimes(t *testing.T) {
	local := time.UnixMilli(1_800_000_000_000)
	signed, signedUntil, localUntil := debugTimes(local, 365*24*time.Hour, 0, time.Hour)
	if want := local.Add(365 * 24 * time.Hour).UnixMilli(); signed != want || signedUntil != want+time.Hour.Milliseconds() {
		t.Errorf("the signed times: %d %d", signed, signedUntil)
	}
	if localUntil != local.Add(time.Hour).UnixMilli() {
		t.Errorf("the local end: %s after the local time, want 1h", time.UnixMilli(localUntil).Sub(local))
	}
	if s, _, _ := debugTimes(local, 0, local.UnixMilli()+5000, time.Hour); s != local.UnixMilli()+5001 {
		t.Errorf("the signed time is not after the last one: %d", s)
	}
}

// TestDebugServiceScopes (S-37, SR-2026-12-02): `debug service on` gives the scope state by default, other scopes and
// an end only when the admin of the device names them, and is refused on a device of a user. A consent of an earlier
// release (no scopes) stays as it was: all scopes, no end.
func TestDebugServiceScopes(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	a := newAgent(t.TempDir(), func() time.Time { return now })
	a.state = &State{DeviceID: "dev_1"}
	q := func(scope string) *apiv1.DebugQueryInfo { return &apiv1.DebugQueryInfo{Id: "dq_1", Scope: scope} }
	ctx := t.Context()
	if err := a.SetDebug(ctx, &localv1.SetDebugRequest{Service: "on"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.debugData(ctx, q("state")); err != nil {
		t.Errorf("the default scope state: %v", err)
	}
	if _, err := a.debugData(ctx, q("logs")); err == nil {
		t.Error("service on without scopes answers the scope logs")
	}
	if err := a.SetDebug(ctx, &localv1.SetDebugRequest{Service: "on", Scopes: []string{"all"}, ForMs: time.Hour.Milliseconds()}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.debugData(ctx, q("logs")); err != nil {
		t.Errorf("all scopes: %v", err)
	}
	if st := a.DebugStatus(); st.GetServiceUntilMs() != now.Add(time.Hour).UnixMilli() || len(st.GetServiceScopes()) != len(debugScopes) {
		t.Errorf("the status: %v", st)
	}
	now = now.Add(2 * time.Hour)
	if _, err := a.debugData(ctx, q("state")); err == nil {
		t.Error("an expired consent answers")
	}
	if err := a.SetDebug(ctx, &localv1.SetDebugRequest{Service: "on", Scopes: []string{"keys"}}); err == nil {
		t.Error("an unknown scope accepted")
	}
	// A consent of an earlier release: all scopes, no end.
	a.state.Debug = DebugState{Service: true}
	if _, err := a.debugData(ctx, q("logs")); err != nil {
		t.Errorf("the consent of an earlier release: %v", err)
	}
	// A device of a user: refused (the user turns on a session).
	a.state.Debug, a.state.UserDevice = DebugState{}, true
	if err := a.SetDebug(ctx, &localv1.SetDebugRequest{Service: "on"}); err == nil {
		t.Error("service on accepted on a device of a user")
	}
	if err := a.SetDebug(ctx, &localv1.SetDebugRequest{Service: "off"}); err != nil {
		t.Errorf("service off on a device of a user: %v", err)
	}
}
