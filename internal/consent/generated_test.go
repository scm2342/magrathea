package consent

import (
	"strings"
	"testing"
)

// TestPrivacyIdentity (S-525, SR-2026-12-25): the privacy notice of the generator version 2 names the identity of the
// caller (the services with the option, the offers with it, the namespaces of Kubernetes clusters with identity=):
// the host or the cluster has the table of all users whom the policy admits, also before a connection. The version 1
// stays byte equal, so that a node of an older release makes the same hash.
func TestPrivacyIdentity(t *testing.T) {
	if PrivacyGenerator != 2 {
		t.Fatalf("the generator of the privacy notice is %d, want 2", PrivacyGenerator)
	}
	base := PrivacyFacts{Presence: true, AuditRetentionMs: 30 * 86400_000, DebugAllowed: true}
	id := base
	id.IdentityServices, id.IdentityOffers, id.IdentityNamespaces = 2, 1, 1
	if PrivacyTextVersion(id, 1) != PrivacyTextVersion(base, 1) {
		t.Error("the version 1 names the identity of the caller")
	}
	if PrivacyTextVersion(base, 2) != PrivacyTextVersion(base, 1) {
		t.Error("the version 2 without the identity is not the text of the version 1")
	}
	text := PrivacyText(id)
	for _, want := range []string{"your login, the names of your devices and your groups",
		"also before a connection", "(setting: identity of the caller, on: 2 services, 1 offer, 1 namespace of a " +
			"Kubernetes cluster)"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text of the version 2 has no %q:\n%s", want, text)
		}
	}
	if CheckText("t", text, MaxText, true) != nil {
		t.Errorf("the text of the version 2 is not a valid document text:\n%s", text)
	}
	for _, f := range []PrivacyFacts{{IdentityServices: 1}, {IdentityOffers: 1}, {IdentityNamespaces: 1}} {
		g := base
		g.IdentityServices, g.IdentityOffers, g.IdentityNamespaces = f.IdentityServices, f.IdentityOffers,
			f.IdentityNamespaces
		if PrivacyText(g) == PrivacyText(base) {
			t.Errorf("%+v does not change the text", f)
		}
	}
}

// TestPrivacyGatekeepers (plan 79 §4.9): the privacy notice names the gatekeepers (the verdicts with their reasons and
// texts, the data of the scope) and the ones with the right presence; without a gatekeeper the text does not change.
func TestPrivacyGatekeepers(t *testing.T) {
	base := PrivacyFacts{Presence: true, AuditRetentionMs: 30 * 86400_000, DebugAllowed: true}
	gk := base
	gk.Gatekeepers = 2
	text := PrivacyText(gk)
	for _, want := range []string{"can restrict your devices", "verdicts on your devices with their reasons and texts",
		"(setting: gatekeepers: 2 gatekeepers)"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "last saw") {
		t.Errorf("the presence without the right:\n%s", text)
	}
	gk.GatekeeperPresence = 1
	if text = PrivacyText(gk); !strings.Contains(text, "last saw the devices of its scope. (setting: gatekeeper "+
		"presence: 1 of 2)") {
		t.Errorf("the presence:\n%s", text)
	}
	if CheckText("t", text, MaxText, true) != nil {
		t.Errorf("not a valid document text:\n%s", text)
	}
	gk.Presence = false // the view of the connected devices off: no gatekeeper reads it
	if strings.Contains(PrivacyText(gk), "last saw") {
		t.Errorf("the presence of a gatekeeper with the view off:\n%s", PrivacyText(gk))
	}
	if strings.Contains(PrivacyText(base), "gatekeeper") {
		t.Errorf("a text without a gatekeeper names one:\n%s", PrivacyText(base))
	}
}
