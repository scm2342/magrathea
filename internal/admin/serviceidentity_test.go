package admin

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestServiceIdentities (plan 61 §10): the identities for each state filter of the device lists; a removed service
// has none; an older node and a role without the right give no identities and no error.
func TestServiceIdentities(t *testing.T) {
	v := &apiv1.ListDeviceServicesResponse{Services: []*apiv1.DeviceServiceInfo{
		{Name: "wiki", State: "active", Identities: []*apiv1.ServiceIdentityInfo{{Name: "wiki.nas", HostName: "nas",
			Runs: true}, {Name: "wiki.backup", HostName: "backup"}}},
		{Name: "dev", State: "pending", Identities: []*apiv1.ServiceIdentityInfo{{Name: "dev.laptop.alice", HostName: "laptop"}}},
		{Name: "old", State: "removed", Identities: []*apiv1.ServiceIdentityInfo{{Name: "old.nas", HostName: "nas"}}},
	}}
	names := func(filter string) string {
		var out []string
		for _, i := range ServiceIdentities(v, filter) {
			out = append(out, i.Name)
		}
		return strings.Join(out, ",")
	}
	for filter, want := range map[string]string{"": "dev.laptop.alice,wiki.backup,wiki.nas",
		"all": "dev.laptop.alice,wiki.backup,wiki.nas", "service": "dev.laptop.alice,wiki.backup,wiki.nas",
		"waiting": "dev.laptop.alice", "pending": "dev.laptop.alice", "active": "wiki.nas", "revoked": "",
		"suspended": ""} {
		if got := names(filter); got != want {
			t.Errorf("%q: %q, want %q", filter, got, want)
		}
	}
	if got := ServiceIdentities(v, "")[1].StateText(); got != "active, service wiki of backup, not in the overlay" {
		t.Errorf("the state: %q", got)
	}
	// S-430: an identity in the overlay whose proxy does not run.
	v.Services[0].Identities[0].ProxyState, v.Services[0].Identities[0].ProxyReason = "fails", "the start fails: x"
	if got := ServiceIdentities(v, "")[2].StateText(); got != "active, service wiki of nas, the proxy fails: the start fails: x" {
		t.Errorf("the state with the proxy: %q", got)
	}
	// Plan 71 §8: an identity with a signing key says it in both lists; one without it says nothing.
	v.Services[0].Identities[1].SigningKey = true
	if got := ServiceIdentities(v, "")[1]; !got.SigningKey || !strings.HasSuffix(got.StateText(), ", signing key") {
		t.Errorf("the signing key: %+v %q", got, got.StateText())
	}
	var with []string
	for _, l := range ServiceLines(v) {
		if strings.Contains(l, SigningKeyText) {
			with = append(with, strings.Fields(l)[0])
		}
	}
	if strings.Join(with, ",") != "wiki.backup" || strings.Contains(ServiceIdentities(v, "")[2].StateText(), "signing key") {
		t.Errorf("the identities with a signing key: %v", with)
	}
	for _, code := range []connect.Code{connect.CodeUnimplemented, connect.CodePermissionDenied} {
		if ids, err := ServiceIdentitiesOf(nil, connect.NewError(code, errors.New("x")), ""); err != nil || ids != nil {
			t.Errorf("%v: %v %v", code, ids, err)
		}
	}
	if _, err := ServiceIdentitiesOf(nil, connect.NewError(connect.CodeUnavailable, errors.New("x")), ""); err == nil {
		t.Error("an unavailable node: no error")
	}
}

// TestIdentityStrictLines (plan 77 step f): the lists show identity: strict of a service, an offer and a workload
// class, and the mode of each identity with the end of the warm-up.
func TestIdentityStrictLines(t *testing.T) {
	v := &apiv1.ListDeviceServicesResponse{Mode: "profiles",
		Offers: []*apiv1.ServiceOfferInfo{{TargetKind: "group", TargetName: "staff", Own: true, IdentityStrict: true}},
		Services: []*apiv1.DeviceServiceInfo{{Name: "gitlab", Source: "admin", State: "active", Identity: true,
			IdentityStrict: true, Identities: []*apiv1.ServiceIdentityInfo{{Name: "gitlab.web1", HostName: "web1",
				Capable: true, Key: true, Runs: true, IdentityState: "active", IdentityMode: "table",
				IdentityModeReason: "warm-up", IdentityCertFromMs: 1_800_000_000_000}}}}}
	text := strings.Join(ServiceLines(v), "\n")
	for _, want := range []string{"offer group staff: groups , at most 0 services, approval , own, identity: strict",
		"service gitlab (admin, active): ports , groups , identity of the caller, identity: strict",
		"; the identity of the caller on (active; mode table: waits for the warm-up until 2027-01-15T08:00:00Z)"} {
		if !strings.Contains(text, want) {
			t.Errorf("the lines have no %q:\n%s", want, text)
		}
	}
	w := &apiv1.WorkloadClassInfo{Class: &raftv1.PutWorkloadClass{Identity: true, IdentityStrict: true},
		IdentityState: "active", IdentityMode: "strict"}
	if got := WorkloadClassText(w); !strings.Contains(got, ", identity of the caller, identity: strict on (active; "+
		"mode strict: only the table of the callers)") {
		t.Errorf("the class: %q", got)
	}
}
