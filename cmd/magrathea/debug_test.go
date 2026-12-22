//go:build !magrathea_agent

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// TestServiceText (S-37, SR-2026-12-02): the status says the scopes and the end of the consent for the sessions of an
// admin, and a consent of an earlier release (all scopes, no end) with the hint to set it again.
func TestServiceText(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	for _, c := range []struct {
		st   *localv1.GetDebugResponse
		want string
	}{
		{&localv1.GetDebugResponse{Service: true}, "a consent of an earlier release"},
		{&localv1.GetDebugResponse{Service: true, ServiceScopes: []string{"state"}}, "scopes state, no end"},
		{&localv1.GetDebugResponse{Service: true, ServiceScopes: []string{"logs", "state"},
			ServiceUntilMs: now.Add(time.Hour).UnixMilli()}, "scopes logs, state, until"},
		{&localv1.GetDebugResponse{Service: true, ServiceScopes: []string{"state"},
			ServiceUntilMs: now.Add(-time.Hour).UnixMilli()}, "the consent ended"},
	} {
		if got := serviceText(c.st, now); !strings.Contains(got, c.want) {
			t.Errorf("%v: %q, want %q", c.st, got, c.want)
		}
	}
}

// TestDebugGrantText (release 0.40, plan 47 §6.1): the status names the admin of a session under the grant, the limits
// of the grant, and the pause.
func TestDebugGrantText(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	st := &localv1.GetDebugResponse{AdminUntilMs: now.Add(time.Hour).UnixMilli(), Admin: "alice",
		ServerUntilMs: now.Add(7 * 24 * time.Hour).UnixMilli(), PauseUntilMs: now.Add(2 * time.Hour).UnixMilli(),
		Grant: &localv1.LocalGrant{Title: "Help desk", Version: 2, Limits: &signv1.DebugGrant{MaxSessionMs: 3600_000,
			Scopes: []string{"network", "state"}, PauseMs: 86400_000}}}
	var b strings.Builder
	debugText(&b, st, now)
	for _, want := range []string{"started by the admin alice", `"Help desk" version 2 accepted`, "at most 1 hour",
		"scopes network, state, no MCP", "a pause of 1 day", "Pause: no session of an admin until"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "service device") || strings.Contains(b.String(), "not permitted") {
		t.Errorf("the text of a service device:\n%s", b.String())
	}
}

// TestDebugGrantMerge (release 0.40): the next version of a debug grant keeps the limits and the own text that the
// command line does not set.
func TestDebugGrantMerge(t *testing.T) {
	l := &signv1.DebugGrant{MaxSessionMs: 3600_000, Scopes: []string{"state"}, PauseMs: 86400_000}
	// S-467: the current version can have the text of the generator version 1 (an earlier release) or 2.
	for _, gen := range []uint32{1, consent.DebugGrantGenerator} {
		cur := &apiv1.Document{Id: "doc_1", Type: consent.TypeDebugGrant, Title: "T", Target: "network",
			Text: consent.GrantTextVersion("Own text.", l, gen), DebugGrant: l, Generator: gen}
		op := &raftv1.PutDocument{DocumentId: "doc_1", Type: consent.TypeDebugGrant, DebugGrant: &signv1.DebugGrant{Mcp: true}}
		mergeDocument(op, cur, map[string]bool{"id": true, "mcp": true})
		g := op.GetDebugGrant()
		if op.GetText() != "Own text." || g.GetMaxSessionMs() != 3600_000 || !g.GetMcp() || g.GetPauseMs() != 86400_000 ||
			strings.Join(g.GetScopes(), ",") != "state" {
			t.Fatalf("the next version of the generator %d: %v", gen, op)
		}
	}
}

// TestAdminDebugSessionParse: admin debug session <device> on|off (the device before the word, as the usage says)
// parses; before, on and off were subcommands, and the device was an "unknown command". The test client fails at the
// socket (exit 1), not at the parse (exit 2).
func TestAdminDebugSessionParse(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"admin", "-yes", "-dir", dir, "-socket", dir + "/none.sock", "debug", "session", "-for", "30m", "box", "on"},
		{"admin", "-yes", "-dir", dir, "-socket", dir + "/none.sock", "debug", "session", "box", "off"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code == 2 || strings.Contains(errb.String(), "unknown command") {
			t.Errorf("%v: the usage (%s)", args, errb.String())
		}
	}
}
