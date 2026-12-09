package consent

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestDebugGrantLimits (plan 47 §6.1): the defaults, the ranges, the text of the limits and the hash.
func TestDebugGrantLimits(t *testing.T) {
	g, err := NormalizeDebugGrant(nil)
	if err != nil || g.GetMaxSessionMs() != DefaultGrantSession.Milliseconds() || g.GetPauseMs() != DefaultGrantPause.Milliseconds() ||
		strings.Join(g.GetScopes(), ",") != "network,state" || g.GetMcp() {
		t.Fatalf("the defaults: %v %v", g, err)
	}
	for _, bad := range []*signv1.DebugGrant{{MaxSessionMs: 1000}, {MaxSessionMs: (25 * time.Hour).Milliseconds()},
		{PauseMs: 1000}, {PauseMs: (31 * 24 * time.Hour).Milliseconds()}, {Scopes: []string{"keys"}}} {
		if _, err := NormalizeDebugGrant(bad); err == nil {
			t.Errorf("accepted: %v", bad)
		}
	}
	g, _ = NormalizeDebugGrant(&signv1.DebugGrant{MaxSessionMs: 3600_000, Scopes: []string{"logs", "state", "logs"}, Mcp: true,
		PauseMs: 2 * 86400_000})
	if strings.Join(g.GetScopes(), ",") != "logs,state" {
		t.Errorf("the scopes: %v", g.GetScopes())
	}
	text := DebugGrantText(g)
	for _, want := range []string{"at most 1 hour long", "the logs of the agent", "the state of the device", "through an AI tool",
		"for 2 days"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text has no %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "metrics") || text != DebugGrantText(g) || CheckText("t", text, MaxText, true) != nil {
		t.Errorf("the text:\n%s", text)
	}
	d := &apiv1.Document{Id: "doc_1", Kind: KindGrant, Type: TypeDebugGrant, Title: "T", Text: GrantText("Own.\n", g), Version: 1,
		Generator: DebugGrantGenerator, DebugGrant: g}
	if err := CheckGrantText(d); err != nil || !strings.HasPrefix(d.GetText(), "Own.\n\nWith this grant") {
		t.Fatalf("the text of the version: %v\n%s", err, d.GetText())
	}
	h := DocumentHash("net_1", d)
	d.DebugGrant = &signv1.DebugGrant{MaxSessionMs: 3600_000, Scopes: []string{"logs", "state"}, Mcp: false, PauseMs: 2 * 86400_000}
	if string(DocumentHash("net_1", d)) == string(h) {
		t.Error("the hash does not cover the limits")
	}
	if CheckGrantText(d) == nil {
		t.Error("a text with other limits passed")
	}
	// An acknowledgement keeps the hash of release 0.35.
	a := &apiv1.Document{Id: "doc_1", Kind: KindAcknowledgement, Type: TypeTerms, Title: "T", Text: "Rules.", Version: 1}
	if string(DocumentHash("net_1", a)) != string(Hash("net_1", "doc_1", KindAcknowledgement, TypeTerms, "T", "Rules.", 1)) {
		t.Error("the hash of an acknowledgement changed")
	}
	if Words(90*time.Minute) != "90 minutes" || Words(48*time.Hour) != "2 days" || Words(time.Hour) != "1 hour" {
		t.Error("the words of a duration")
	}
}

// TestGeneratedTexts (plan 47 §5.2, §5.3): the same facts give the same text; each setting changes it; the order of
// the offers does not.
func TestGeneratedTexts(t *testing.T) {
	f := PrivacyFacts{Presence: true, AuditRetentionMs: 30 * 86400_000, DebugAllowed: true}
	base := PrivacyText(f)
	if base != PrivacyText(f) || !strings.Contains(base, "keeps them for 30 days") || CheckText("t", base, MaxText, true) != nil {
		t.Fatalf("the base text:\n%s", base)
	}
	for name, change := range map[string]func(*PrivacyFacts){
		"presence":  func(f *PrivacyFacts) { f.Presence = false },
		"paths":     func(f *PrivacyFacts) { f.PathReports = true },
		"debug":     func(f *PrivacyFacts) { f.DebugGrant = true },
		"webhook":   func(f *PrivacyFacts) { f.Webhook = true },
		"backups":   func(f *PrivacyFacts) { f.Backups, f.BackupTargets = true, 2 },
		"idps":      func(f *PrivacyFacts) { f.Idps = 1 },
		"exit":      func(f *PrivacyFacts) { f.ExitOffers = 1 },
		"telemetry": func(f *PrivacyFacts) { f.Telemetry = true },
	} {
		g := f
		change(&g)
		if PrivacyText(g) == base {
			t.Errorf("%s does not change the text", name)
		}
	}
	a := []ExitOffer{{Target: "group:b", ExitNodes: []string{"y", "x"}, KillSwitch: "on"}, {Target: "group:a", KillSwitch: "off"}}
	b := []ExitOffer{a[1], {Target: "group:b", ExitNodes: []string{"x", "y"}, KillSwitch: "on"}}
	if ExitNoticeText(a) != ExitNoticeText(b) || !strings.Contains(ExitNoticeText(a), "through the exit node x or y") {
		t.Errorf("the exit notice:\n%s", ExitNoticeText(a))
	}
	// S-201 (SR-2026-12-09): the path reports have no addresses of the internet (only the overlay addresses).
	if p := PrivacyText(PrivacyFacts{PathReports: true}); strings.Contains(p, "addresses of the internet that they use") ||
		!strings.Contains(p, "without the addresses of the internet") {
		t.Errorf("the text of the path reports:\n%s", p)
	}
	if WithOwn("", "G") != "G" || WithOwn("O\n", "G") != "O\n\nG" {
		t.Error("WithOwn")
	}
}
