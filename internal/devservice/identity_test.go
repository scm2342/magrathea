package devservice

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestIdentityTableService (plan 74 step b, question 633): the field service of the identity of the caller is the
// device name of the service identity (<service>.<host>) on each transport, also on a unix socket. A bundle without
// identity_name (before the gate check/fixes-0.58): the label.
func TestIdentityTableService(t *testing.T) {
	ids := map[string]bool{"a": true, "b": true, "c": true}
	b := &apiv1.ConfigBundle{Services: []*apiv1.ServiceConfig{
		{IdentityId: "a", Name: "gitlab", IdentityName: "gitlab.web1", SignedService: "gitlab.web1"},
		{IdentityId: "b", Name: "wiki", SignedService: "wiki.web1"},
		{IdentityId: "c", Name: "chat"},
	}}
	got := identityTables(b, "net", ids)
	for id, want := range map[string]string{"a": "gitlab.web1", "b": "wiki", "c": "chat"} {
		if s := got[id].Service; s != want {
			t.Errorf("service of %s: %q, want %q", id, s, want)
		}
	}
}

// TestSignedWithoutSignedService (plan 74 step b, release 0.59): the agent takes the name of the signed identity from
// identity_name; the bundle field signed_service is only for the agents of release 0.57.
func TestSignedWithoutSignedService(t *testing.T) {
	s := &apiv1.ServiceConfig{Name: "gitlab", IdentityName: "gitlab.web1", SignedState: signedPossible}
	if !SignedPossible(s) {
		t.Error("the signed identity is not possible with identity_name only")
	}
	if got := SignedName(s); got != "gitlab.web1" {
		t.Errorf("SignedName %q", got)
	}
	old := &apiv1.ServiceConfig{Name: "wiki", SignedService: "wiki.web1", SignedState: signedPossible}
	if SignedPossible(old) || SignedName(old) != "" {
		t.Error("signed_service without identity_name (a server node of release 0.57) gives a signed identity")
	}
}
