package admin

import (
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestServiceOps (plan 61 §9): the operations of the frontends from names: a service of an admin (a change keeps its
// ID), an offer of a profile or of a group, the approval with the content of the view; a service by its ID, by
// <service>.<host> or by its name.
func TestServiceOps(t *testing.T) {
	l := ServiceLookup{
		Hosts: []*apiv1.Device{{Id: "dev_b", Name: "web2"}, {Id: "dev_a", Name: "web1"},
			{Id: "nod_1", Name: "n1", ServerNode: true}},
		Groups:   []*apiv1.Group{{Id: "grp_2", Name: "share-web"}, {Id: "grp_1", Name: "share-git"}},
		Profiles: []*apiv1.Profile{{Id: "prf_1", Name: "web"}},
		NewID:    func(p string) (string, error) { return p + "_new", nil },
	}
	v := &apiv1.ListDeviceServicesResponse{Services: []*apiv1.DeviceServiceInfo{
		{Id: "dsv_1", Name: "gitlab", Source: "admin", State: "active",
			Identities: []*apiv1.ServiceIdentityInfo{{Name: "gitlab.web1.home.internal"}}},
		{Id: "dsv_2", Name: "wiki", Source: "device", State: "pending", Ports: []uint32{443}, GroupIds: []string{"grp_2"},
			ZoneNames: []string{"wiki"}, Identities: []*apiv1.ServiceIdentityInfo{{Name: "wiki.web1.home.internal"}}},
		{Id: "dsv_3", Name: "wiki", Source: "device", State: "active",
			Identities: []*apiv1.ServiceIdentityInfo{{Name: "wiki.web2.home.internal"}}},
	}}
	op, err := PutServiceOp(v, l, ServiceSpec{Name: "gitlab", Hosts: []string{"web2", "web1"}, Ports: []uint32{443, 22, 443},
		Groups: []string{"share-web", "share-git"}, ZoneNames: []string{"git"}})
	if err != nil || op.GetId() != "dsv_1" || !slices.Equal(op.GetHostIds(), []string{"dev_a", "dev_b"}) ||
		!slices.Equal(op.GetPorts(), []uint32{22, 443}) || !slices.Equal(op.GetGroups(), []string{"grp_1", "grp_2"}) {
		t.Errorf("a change: %v %v", op, err)
	}
	if op, err := PutServiceOp(v, l, ServiceSpec{Name: "mail", Hosts: []string{"web1"}, Ports: []uint32{25}}); err != nil ||
		op.GetId() != "dsv_new" {
		t.Errorf("a new service: %v %v", op, err)
	}
	for _, bad := range []ServiceSpec{{Name: "x", Hosts: []string{"n1"}, Ports: []uint32{1}},
		{Name: "x", Hosts: []string{"web1"}, Ports: []uint32{1}, Groups: []string{"nope"}}, {Name: "x", Hosts: []string{"web1"}}} {
		if _, err := PutServiceOp(v, l, bad); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
	o, err := ServiceOfferOp(l, ServiceOfferSpec{Profile: "web", Groups: []string{"share-web"}, Max: 3,
		Lifetime: 2 * time.Hour, Approval: "none", ZoneNames: []string{"wiki", "web*"}})
	if err != nil || o.GetTargetKind() != "profile" || o.GetTargetId() != "prf_1" || o.GetLifetimeMs() != 7_200_000 ||
		!slices.Equal(o.GetZoneNames(), []string{"web*", "wiki"}) || !slices.Equal(o.GetGroups(), []string{"grp_2"}) {
		t.Errorf("an offer: %v %v", o, err)
	}
	if o, err := ServiceOfferOp(l, ServiceOfferSpec{Group: "share-git", Clear: true}); err != nil ||
		o.GetTargetKind() != "group" || o.GetTargetId() != "grp_1" || !o.GetClear() || len(o.GetGroups()) != 0 {
		t.Errorf("a clear: %v %v", o, err)
	}
	if _, err := ServiceOfferOp(l, ServiceOfferSpec{Profile: "web", Group: "share-git"}); err == nil {
		t.Error("an offer of a profile and a group")
	}
	for ref, want := range map[string]string{"dsv_3": "dsv_3", "wiki.web1": "dsv_2", "wiki.web2.home.internal": "dsv_3",
		"gitlab": "dsv_1"} {
		if s, err := ServiceByRef(v, ref); err != nil || s.GetId() != want {
			t.Errorf("%s: %v %v", ref, s, err)
		}
	}
	if _, err := ServiceByRef(v, "wiki"); err == nil || !strings.Contains(err.Error(), "<service>.<host>") {
		t.Errorf("two device services with one name: %v", err)
	}
	a, err := ApproveServiceOp(v.GetServices()[1])
	if err != nil || a.GetId() != "dsv_2" || !slices.Equal(a.GetGroups(), []string{"grp_2"}) ||
		!slices.Equal(a.GetZoneNames(), []string{"wiki"}) || !slices.Equal(a.GetPorts(), []uint32{443}) {
		t.Errorf("the approval: %v %v", a, err)
	}
	if _, err := ApproveServiceOp(v.GetServices()[2]); err == nil {
		t.Error("the approval of an active service")
	}
}
