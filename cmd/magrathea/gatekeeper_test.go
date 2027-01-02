//go:build !magrathea_agent

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// fakeGatekeeper records the sent verdicts; diff is the difference of the check on the other node.
type fakeGatekeeper struct {
	sent []*signv1.GatekeeperVerdict
	diff []string
}

func (f *fakeGatekeeper) Info(context.Context) (*apiv1.GetGatekeeperResponse, error) {
	return &apiv1.GetGatekeeperResponse{Id: "gtk_1", Name: "wonko", ScopeKind: "group", ScopeName: "managed",
		Mode: "verdict", Paused: true, LastTimeMs: 1}, nil
}

func (f *fakeGatekeeper) Verdicts(context.Context, []string) (*apiv1.ListVerdictsResponse, error) {
	return &apiv1.ListVerdictsResponse{Verdicts: []*apiv1.VerdictRecord{{DeviceId: "dev_a", State: "restrict",
		Reason: "no-agent", Text: "The agent is missing.", Result: "applied", Cause: true, TimeMs: 1}}}, nil
}

func (f *fakeGatekeeper) Scope(context.Context) ([]*apiv1.ScopeDevice, error) {
	return []*apiv1.ScopeDevice{{DeviceId: "dev_a", Name: "laptop", State: "active", KeyEpoch: 2, KeyId: "k"}}, nil
}

func (f *fakeGatekeeper) Presence(context.Context) (*apiv1.ListPresenceResponse, error) {
	return &apiv1.ListPresenceResponse{Devices: []*apiv1.DevicePresence{{DeviceId: "dev_a", SeenMs: 1_800_000_000_000},
		{DeviceId: "dev_b"}}, StateTimeMs: 1}, nil
}

func (f *fakeGatekeeper) ChainFile(context.Context) ([]byte, error) { return []byte("Q0hBSU4=\n"), nil }

func (f *fakeGatekeeper) Send(_ context.Context, list []*signv1.GatekeeperVerdict) ([]*admin.BatchResult, error) {
	f.sent = append(f.sent, list...)
	r := &admin.BatchResult{TimeMs: 1, Node: "nod_a", Checked: "nod_b", Differences: f.diff}
	for _, v := range list {
		r.Results = append(r.Results, &apiv1.VerdictResult{DeviceId: v.GetDeviceId(), Result: "applied"})
	}
	return []*admin.BatchResult{r}, nil
}

// TestGatekeeperCommand (plan 79 §4.13): the flags of verdict and sync make the verdicts; a difference of the check
// on another node is an error; the reads print their tables; no token is an error.
func TestGatekeeperCommand(t *testing.T) {
	f := &fakeGatekeeper{}
	old := newGatekeeper
	newGatekeeper = func(_ context.Context, text string) (gatekeeperAPI, error) {
		if text != "MGK1:test" {
			t.Errorf("the token text %q", text)
		}
		return f, nil
	}
	t.Cleanup(func() { newGatekeeper = old })
	t.Setenv(admin.EnvGatekeeperTokenFile, "")
	t.Setenv(admin.EnvGatekeeperToken, "")
	cmd := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"gatekeeper"}, args...), &out, &errb)
		return code, out.String(), errb.String()
	}
	if code, _, errs := cmd("show"); code == 0 || !strings.Contains(errs, "no gatekeeper token") {
		t.Fatalf("without a token: %d %s", code, errs)
	}
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("MGK1:test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := cmd("-token-file", tokFile, "verdict", "-device", "dev_a", "-restrict", "-reason", "no-agent",
		"-text", "The agent is missing.", "-end", "72h")
	if code != 0 || !strings.Contains(out, "dev_a") || !strings.Contains(errs, "checked on nod_b") {
		t.Fatalf("verdict: %d %s %s", code, out, errs)
	}
	v := f.sent[0]
	if v.GetState() != "restrict" || v.GetReason() != "no-agent" || v.GetText() != "The agent is missing." ||
		v.GetEndMs() < time.Now().Add(71*time.Hour).UnixMilli() {
		t.Errorf("the verdict: %v", v)
	}
	t.Setenv(admin.EnvGatekeeperToken, "MGK1:test")
	if code, _, _ := cmd("verdict", "-device", "dev_a", "-restrict", "-ok"); code != 2 {
		t.Errorf("-restrict and -ok: %d", code)
	}
	if code, _, _ := cmd("verdict", "-device", "dev_a"); code != 2 {
		t.Errorf("neither -restrict nor -ok: %d", code)
	}
	file := filepath.Join(dir, "verdicts.json")
	if err := os.WriteFile(file, []byte(`[{"device": "dev_a", "state": "ok"},
		{"device": "dev_b", "state": "restrict", "reason": "old-os", "end": "2030-01-01T00:00:00Z"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.sent = nil
	if code, _, errs := cmd("sync", "-file", file); code != 0 || len(f.sent) != 2 || f.sent[1].GetEndMs() !=
		time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli() {
		t.Fatalf("sync: %d %s %v", code, errs, f.sent)
	}
	if err := os.WriteFile(file, []byte(`[{"device": "dev_a", "state": "ok", "colour": "red"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := cmd("sync", "-file", file); code == 0 {
		t.Error("an unknown field in the file")
	}
	// A difference on the other node: an error.
	f.diff = []string{"dev_a: the other node has no verdict of this batch"}
	if code, _, errs := cmd("verdict", "-device", "dev_a", "-ok"); code == 0 || !strings.Contains(errs, "has differences") ||
		!strings.Contains(errs, "false result") {
		t.Errorf("a difference: %d %s", code, errs)
	}
	for args, want := range map[string]string{"verdicts": "The agent is missing.", "scope": "laptop",
		"show": "paused", "chain": "Q0hBSU4=", "presence": "2027-01-15T08:00:00Z"} {
		if code, out, errs := cmd(args); code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s %s", args, code, out, errs)
		}
	}
	if code, out, _ := cmd("scope", "-json"); code != 0 || !strings.Contains(out, `"key_epoch"`) {
		t.Errorf("scope -json: %d %s", code, out)
	}
	if code, out, _ := cmd("presence"); code != 0 || !strings.Contains(out, "dev_b") {
		t.Errorf("presence of a device that no node saw: %d %s", code, out)
	}
	if code, out, _ := cmd("presence", "-json"); code != 0 || !strings.Contains(out, `"seen_ms"`) {
		t.Errorf("presence -json: %d %s", code, out)
	}
}
