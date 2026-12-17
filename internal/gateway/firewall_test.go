package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/testplatform"
)

// fakeRuleset is an answer of nft -j list ruleset: the table of Magrathea (with the counter of the drop of S-243) and
// a table of the host admin.
func fakeRuleset(otherPackets int, hostPolicy string, dropAll bool) string {
	objs := []any{
		map[string]any{"metainfo": map[string]any{"json_schema_version": 1}},
		map[string]any{"table": map[string]any{"family": "inet", "name": "magrathea"}},
		map[string]any{"chain": map[string]any{"family": "inet", "table": "magrathea", "name": "forward",
			"type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}},
		map[string]any{"rule": map[string]any{"family": "inet", "table": "magrathea", "chain": "forward",
			"comment": "other forwarding", "expr": []any{
				map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "nfproto"}}, "right": "ipv4"}},
				map[string]any{"counter": map[string]any{"packets": otherPackets, "bytes": otherPackets * 60}},
				map[string]any{"drop": nil}}}},
		map[string]any{"table": map[string]any{"family": "ip", "name": "filter"}},
		map[string]any{"chain": map[string]any{"family": "ip", "table": "filter", "name": "FORWARD",
			"type": "filter", "hook": "forward", "prio": 0, "policy": hostPolicy}},
		map[string]any{"chain": map[string]any{"family": "ip", "table": "filter", "name": "DOCKER-USER"}},
		// A rule that drops all in a chain that is not a base chain: not found (the keeper does not follow jumps).
		map[string]any{"rule": map[string]any{"family": "ip", "table": "filter", "chain": "DOCKER-USER",
			"expr": []any{map[string]any{"drop": nil}}}},
	}
	if dropAll {
		objs = append(objs, map[string]any{"rule": map[string]any{"family": "ip", "table": "filter", "chain": "FORWARD",
			"expr": []any{map[string]any{"counter": map[string]any{"packets": 1, "bytes": 1}}, map[string]any{"drop": nil}}}})
	}
	b, _ := json.Marshal(map[string]any{"nftables": objs})
	return string(b)
}

// TestOtherDrops (question 440): the base chains of other tables on the hook forward with the policy drop, or with a
// rule that drops all; the details only for the log of the host.
func TestOtherDrops(t *testing.T) {
	for _, c := range []struct {
		policy  string
		dropAll bool
		want    bool
	}{{"accept", false, false}, {"drop", false, true}, {"accept", true, true}} {
		rs, err := parseRuleset(fakeRuleset(0, c.policy, c.dropAll))
		if err != nil {
			t.Fatal(err)
		}
		details := rs.otherDrops("forward")
		if got := len(details) > 0; got != c.want {
			t.Errorf("policy %s, drop all %v: %v", c.policy, c.dropAll, details)
		}
		for _, d := range details {
			if !strings.Contains(d, "ip filter") || !strings.Contains(d, "FORWARD") {
				t.Errorf("the detail names the table and the chain for the log of the host: %q", d)
			}
		}
		if p := rs.otherForwardingPackets(); p != 0 {
			t.Errorf("the counter of the drop of S-243: %d", p)
		}
	}
	rs, _ := parseRuleset(fakeRuleset(7, "accept", false))
	if p := rs.otherForwardingPackets(); p != 7 {
		t.Errorf("the counter of the drop of S-243: %d, want 7", p)
	}
	if _, err := parseRuleset("not json"); err == nil {
		t.Error("parsed a bad answer")
	}
}

// statusKeeper is a keeper with a status file and the fake system that answers nft -j list ruleset.
type rulesetSystem struct {
	fakeSystem
	ruleset string
}

func (r *rulesetSystem) Nft(ctx context.Context, stdin string, args ...string) (string, error) {
	if strings.Join(args, " ") == "-j list ruleset" {
		r.calls = append(r.calls, "-j list ruleset")
		return r.ruleset, nil
	}
	return r.fakeSystem.Nft(ctx, stdin, args...)
}

func readStatus(t *testing.T, path string) Status {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// TestKeeperStatus (plan 54 §4, question 440): the keeper writes the mode and the warnings as codes, without the names
// of tables or chains.
func TestKeeperStatus(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, office(false).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &rulesetSystem{fakeSystem: fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}},
		ruleset: fakeRuleset(0, "drop", false)}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	statusPath := filepath.Join(dir, StatusFile)
	k := &Keeper{Path: path, Sys: sys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), StatusPath: statusPath,
		now: func() time.Time { return now }}
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	s := readStatus(t, statusPath)
	if s.Mode != ModeManaged || !slices.Equal(s.Warnings, []string{WarnOtherDropForward}) || !s.Time.Equal(now) {
		t.Errorf("status %+v", s)
	}
	b, _ := os.ReadFile(statusPath)
	if strings.Contains(string(b), "FORWARD") || strings.Contains(string(b), "filter") {
		t.Errorf("the status has names of the host firewall: %s", b)
	}
	if fi, err := os.Stat(statusPath); err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o640) {
		t.Errorf("the mode of the status file: %v %v", fi.Mode(), err)
	}
	// The drop of S-243 counts packets: a warning for 10 minutes after the last new packet.
	sys.ruleset = fakeRuleset(3, "accept", false)
	now = now.Add(time.Minute)
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if s := readStatus(t, statusPath); !slices.Equal(s.Warnings, []string{WarnOtherForwarding}) {
		t.Errorf("after new packets: %+v", s)
	}
	now = now.Add(9 * time.Minute)
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if s := readStatus(t, statusPath); !slices.Equal(s.Warnings, []string{WarnOtherForwarding}) {
		t.Errorf("9 minutes later: %+v", s)
	}
	now = now.Add(2 * time.Minute)
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if s := readStatus(t, statusPath); len(s.Warnings) != 0 {
		t.Errorf("11 minutes without new packets: %+v", s)
	}
}

// TestKeeperModes (plan 54 §3, question 438): protect has no NAT and does not change the forwarding (it gives back the
// forwarding that it turned on); off has no table. The status warns when the routes need the forwarding and it is off.
func TestKeeperModes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, office(false).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &rulesetSystem{fakeSystem: fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}},
		ruleset: fakeRuleset(0, "accept", false)}
	statusPath := filepath.Join(dir, StatusFile)
	k := &Keeper{Path: path, Sys: sys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), StatusPath: statusPath}
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if sys.sysctls[Forward4] != "1" || !strings.Contains(sys.table, "masquerade") {
		t.Fatalf("managed: %v\n%s", sys.sysctls, sys.table)
	}
	k.Mode = ModeProtect
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sys.table, "masquerade") || strings.Contains(sys.table, "forwarding_v4") ||
		!strings.Contains(sys.table, `iifname "mg0" counter drop`) {
		t.Errorf("protect: the drops, no NAT, no marker:\n%s", sys.table)
	}
	if sys.sysctls[Forward4] != "0" || sys.sysctls[Forward6] != "0" {
		t.Errorf("protect gives back the forwarding that Magrathea turned on: %v", sys.sysctls)
	}
	s := readStatus(t, statusPath)
	if s.Mode != ModeProtect || !slices.Equal(s.Warnings, []string{WarnForwardingOff}) {
		t.Errorf("protect, the forwarding off: %+v", s)
	}
	sys.sysctls[Forward4], sys.sysctls[Forward6] = "1", "1" // the host admin turns it on
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if s := readStatus(t, statusPath); len(s.Warnings) != 0 {
		t.Errorf("protect, the forwarding on: %+v", s)
	}
	k.Mode = ModeOff
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if sys.table != "" || sys.sysctls[Forward4] != "1" {
		t.Errorf("off: no table; the forwarding of the host admin stays: %q %v", sys.table, sys.sysctls)
	}
	if s := readStatus(t, statusPath); s.Mode != ModeOff {
		t.Errorf("off: %+v", s)
	}
	for _, m := range []string{"", "managed", "protect", "off"} {
		if _, err := ParseMode(m); err != nil {
			t.Errorf("mode %q: %v", m, err)
		}
	}
	if _, err := ParseMode("none"); err == nil {
		t.Error("accepted the mode none")
	}
}

// TestRules (plan 54 §3): magrathea gateway rules shows the script of the mode: managed with the NAT, protect without.
func TestRules(t *testing.T) {
	s, err := Rules(context.Background(), office(false), ModeManaged)
	if err != nil || !strings.Contains(s, "masquerade") || !strings.Contains(s, `iifname "mg0" counter drop`) {
		t.Fatalf("managed: %v\n%s", err, s)
	}
	s, err = Rules(context.Background(), office(false), ModeProtect)
	if err != nil || strings.Contains(s, "masquerade") || !strings.Contains(s, `iifname "mg0" counter drop`) {
		t.Fatalf("protect: %v\n%s", err, s)
	}
	if _, err := Rules(context.Background(), office(false), "none"); err == nil {
		t.Error("accepted the mode none")
	}
	// S-246 (SR-2026-12-10): the keeper owns the table magrathea (the mode off removes it); the rules for the host
	// admin go into another table.
	s, err = Rules(context.Background(), office(false), ModeOff)
	if err != nil || strings.Contains(s, "table inet magrathea {") || !strings.Contains(s, "table inet magrathea_host {") {
		t.Fatalf("off: the table of the keeper: %v\n%s", err, s)
	}
}

// TestKeeperDiagnosisWarnsOnce (S-259, SR-2026-12-10): a ruleset that the keeper can not read gives one warning, not
// one at each step (10 s).
func TestKeeperDiagnosisWarnsOnce(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, office(false).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &rulesetSystem{fakeSystem: fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}},
		ruleset: "nft: a warning on stderr {"}
	var buf strings.Builder
	k := &Keeper{Path: path, Sys: sys, Log: slog.New(slog.NewTextHandler(&buf, nil)),
		StatusPath: filepath.Join(dir, StatusFile)}
	for range 3 {
		if err := k.Step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(buf.String(), "no diagnosis"); n != 1 {
		t.Errorf("%d warnings:\n%s", n, buf.String())
	}
}
