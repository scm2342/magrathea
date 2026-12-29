package devservice

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestIdentityTableService (plan 74 step b, question 633): the field service of the identity of the caller is the
// device name of the service identity (<service>.<host>) on each transport, also on a unix socket. A bundle of an older
// server node has no identity_name: then the name of the signed identity, then the label.
func TestIdentityTableService(t *testing.T) {
	ids := map[string]bool{"a": true, "b": true, "c": true}
	b := &apiv1.ConfigBundle{Services: []*apiv1.ServiceConfig{
		{IdentityId: "a", Name: "gitlab", IdentityName: "gitlab.web1", SignedService: "gitlab.web1"},
		{IdentityId: "b", Name: "wiki", SignedService: "wiki.web1"},
		{IdentityId: "c", Name: "chat"},
	}}
	got := identityTables(b, "net", ids)
	for id, want := range map[string]string{"a": "gitlab.web1", "b": "wiki.web1", "c": "chat"} {
		if s := got[id].Service; s != want {
			t.Errorf("service of %s: %q, want %q", id, s, want)
		}
	}
}
