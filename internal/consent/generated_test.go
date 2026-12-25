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
