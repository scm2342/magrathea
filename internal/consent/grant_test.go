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
