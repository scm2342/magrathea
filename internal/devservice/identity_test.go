package devservice

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/pkg/serviceid"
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

// TestIdentityTableCertPath (plan 77 §4.7): the file of the generation has the mode and the path of the certificate
// of each service, and the rows stay a list. After the round trip through the file, a caller without a row gets its
// identity from the certificate in the mode certificate; a service without the mode (a server node of an older
// release) keeps the table of today.
func TestIdentityTableCertPath(t *testing.T) {
	path := &apiv1.IdentityCertPath{Zone: "home.internal", Audience: []string{"dev"}, AdmitGroups: []string{"dev"}}
	row := &apiv1.ServiceCaller{Ip4: "10.87.0.9", Kind: "device", CertName: "kiosk.home.internal", Name: "kiosk",
		NebulaPubkey: []byte("k")}
	b := &apiv1.ConfigBundle{Services: []*apiv1.ServiceConfig{
		{IdentityId: "a", Name: "gitlab", IdentityMode: "certificate", CertPath: path,
			Callers: []*apiv1.ServiceCaller{row}},
		{IdentityId: "b", Name: "wiki", CertPath: path},
	}}
	raw, err := json.Marshal(identityTables(b, "net", map[string]bool{"a": true, "b": true}))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), IdentitiesFile)
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadIdentities(file)
	if err != nil {
		t.Fatal(err)
	}
	cert := &callertable.PeerCert{Name: "laptop.alice.home.internal", Key: []byte("k"),
		Groups: []string{"mg:member", "u:alice", "dev"}, Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")}}
	src := netip.MustParseAddr("10.87.0.5")
	if id := got["a"].Lookup(src, cert); id.Kind != serviceid.KindDevice || id.Login != "alice" ||
		!slices.Equal(id.Groups, []string{"dev"}) {
		t.Errorf("the mode certificate: %+v", id)
	}
	if len(got["a"].Callers) != 1 || got["a"].Callers[0].Name != "kiosk" {
		t.Errorf("the rows: %+v", got["a"].Callers)
	}
	if id := got["b"].Lookup(src, cert); id.Kind != serviceid.KindUnknown {
		t.Errorf("without the mode: %+v", id)
	}
}
