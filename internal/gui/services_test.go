package gui

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// DeviceServices is the view of the fake: the gate, an offer of a profile and of a group, a service of an admin that
// runs on laptop, and a service of the device phone that waits for an approval; removed: also a removed service.
func (f *fake) DeviceServices(_ context.Context, removed bool) (*apiv1.ListDeviceServicesResponse, error) {
	v := &apiv1.ListDeviceServicesResponse{Mode: "profiles",
		Offers: []*apiv1.ServiceOfferInfo{
			{TargetKind: "group", TargetId: "grp_dev", TargetName: "dev", Own: true, Max: 3, LifetimeMs: 8 * 3_600_000,
				Approval: "admin"},
			{TargetKind: "profile", TargetId: "prf_servers", TargetName: "servers", Groups: []string{"db"}, Max: 5,
				Approval: "none", ZoneNames: []string{"web*"}, Identity: true, IdentityStrict: true}},
		Services: []*apiv1.DeviceServiceInfo{
			{Id: "dsv_gitlab", Name: "gitlab", Source: "admin", Ports: []uint32{22, 443}, Groups: []string{"db"},
				GroupIds: []string{"grp_db"}, ZoneNames: []string{"git"}, State: "active", Identity: true,
				Identities: []*apiv1.ServiceIdentityInfo{{Id: "dsi_1", HostId: "dev_laptop", HostName: "laptop",
					Name: "gitlab.laptop", Ip4: "10.87.0.40", Key: true, SigningKey: true, Runs: true, Capable: true, HostState: "active",
					IdentityState: "waits", IdentityWaits: "limit", IdentityMode: "table", IdentityModeReason: "warm-up",
					IdentityCertFromMs: time.Date(2026, 12, 20, 9, 30, 0, 0, time.UTC).UnixMilli()}}},
			{Id: "dsv_preview", Name: "preview", Source: "device", Ports: []uint32{3000}, Groups: []string{"dev"},
				GroupIds: []string{"grp_dev"}, State: "pending", EndMs: time.Now().Add(8 * time.Hour).UnixMilli(),
				Identities: []*apiv1.ServiceIdentityInfo{{Id: "dsi_2", HostId: "dev_phone", HostName: "phone",
					Name: "preview.phone", Ip4: "10.87.0.41", Capable: true, HostState: "pending"}}}}}
	if removed {
		v.Services = append(v.Services, &apiv1.DeviceServiceInfo{Id: "dsv_old", Name: "old-wiki", Source: "admin",
			Ports: []uint32{80}, State: "removed"})
	}
	return v, nil
}

// TestServicesPage (plan 61 §10): the gate, the offers, the services and their identities; set the gate, add and
// change a service, remove it, approve a waiting service, set, change and remove an offer.
func TestServicesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/services", nil, nil).Body.String()
	for _, want := range []string{`href="/services"`, "device_services", "offer of the profile", "servers",
		"groups db, at most 5 services, approval none, zone names web*", "offer of the group",
		"lifetime 8 h, own (the other devices of the same user)", "gitlab", "service (admin)",
		"ports 22, 443; groups db; zone names git", "preview", "service (device)",
		`>pending</span> <span class="state-note">waits for an approver`, // the badge has only the state
		"gitlab.laptop", "10.87.0.40 on laptop", "identity of gitlab", "waits for the key of the host",
		// The state has only the word; the signing key and the identity of the caller are details (plan 77 step f,
		// the gallery: a long note made the column of the details narrow).
		`>active</span></td>`, "10.87.0.40 on laptop; it has a signing key",
		"the identity of the caller on (waits: more callers than the limit; mode table: waits for the warm-up until " +
			"2026-12-20T09:<wbr>30:<wbr>00Z)", // a long word gets breaks (breakable) "approval none, zone names web*, identity of the caller, identity: strict",
		"ports 22, 443; groups db; zone names git; identity of the caller", `name="identitystrict"`,
		"/services/gate", "/services/dsv_gitlab/remove", "/services/dsv_preview/approve", "/services/offers",
		"Add or change a service", "Set an offer", "Set the gate", "Remove the offer", `name="removed"`,
		`<datalist id="hosts">`, `<datalist id="targets">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Services has no %q", want)
		}
	}
	if strings.Contains(body, "/services/dsv_gitlab/approve") || strings.Contains(body, "old-wiki") {
		t.Error("an approval of an active service, or a removed service without the filter")
	}
	if b := e.req("GET", "/services?removed=on", nil, nil).Body.String(); !strings.Contains(b, "old-wiki") ||
		strings.Contains(b, "/services/dsv_old/remove") {
		t.Error("the removed services: not shown, or with the action Remove")
	}

	// The gate.
	e.apply(e.req("POST", "/services/gate", url.Values{"mode": {"all"}}, nil))
	if op := e.f.lastOp().GetSetDeviceServices(); op.GetMode() != "all" {
		t.Fatalf("gate: %v", e.f.lastOp())
	}

	// A new service and a change of the service of the admin.
	e.apply(e.req("POST", "/services", url.Values{"name": {"wiki"}, "hosts": {"laptop"}, "ports": {"443, 80"},
		"groups": {"db,dev"}, "zone": {"wiki"}}, nil))
	op := e.f.lastOp().GetPutService()
	if op.GetName() != "wiki" || op.GetId() != "dsv_new" || !slices.Equal(op.GetPorts(), []uint32{80, 443}) ||
		!slices.Equal(op.GetHostIds(), []string{"dev_laptop"}) || !slices.Equal(op.GetGroups(), []string{"grp_db", "grp_dev"}) ||
		!slices.Equal(op.GetZoneNames(), []string{"wiki"}) {
		t.Fatalf("add a service: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/services", url.Values{"name": {"gitlab"}, "hosts": {"laptop,phone"}, "ports": {"443"}}, nil))
	if op := e.f.lastOp().GetPutService(); op.GetId() != "dsv_gitlab" || len(op.GetHostIds()) != 2 || len(op.GetGroups()) != 0 {
		t.Fatalf("change a service: %v", e.f.lastOp())
	}

	// Remove and approve.
	e.apply(e.req("POST", "/services/dsv_gitlab/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetRemoveService(); op.GetId() != "dsv_gitlab" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/services/dsv_preview/approve", url.Values{}, nil))
	if op := e.f.lastOp().GetApproveService(); op.GetId() != "dsv_preview" || !slices.Equal(op.GetPorts(), []uint32{3000}) ||
		!slices.Equal(op.GetGroups(), []string{"grp_dev"}) {
		t.Fatalf("approve: %v", e.f.lastOp())
	}

	// The offers: set (a profile), change (a group), remove.
	e.apply(e.req("POST", "/services/offers", url.Values{"kind": {"profile"}, "target": {"servers"}, "groups": {"db"},
		"max": {"5"}, "approval": {"none"}, "zone": {"web*, api"}}, nil))
	if op := e.f.lastOp().GetPutServiceOffer(); op.GetTargetKind() != "profile" || op.GetTargetId() != "prf_servers" ||
		op.GetMax() != 5 || op.GetApproval() != "none" || !slices.Equal(op.GetGroups(), []string{"grp_db"}) ||
		!slices.Equal(op.GetZoneNames(), []string{"api", "web*"}) || op.GetClear() {
		t.Fatalf("set an offer: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/services/offers", url.Values{"kind": {"group"}, "target": {"dev"}, "own": {"on"},
		"lifetime": {"8h"}}, nil))
	if op := e.f.lastOp().GetPutServiceOffer(); op.GetTargetId() != "grp_dev" || !op.GetOwn() || op.GetMax() != 3 ||
		op.GetLifetimeMs() != 8*3_600_000 || op.GetApproval() != "admin" {
		t.Fatalf("change an offer: %v", e.f.lastOp())
	}
	// S-454: an empty maximum keeps the maximum of the offer (5), not 3.
	e.apply(e.req("POST", "/services/offers", url.Values{"kind": {"profile"}, "target": {"servers"}, "groups": {"db"},
		"approval": {"none"}}, nil))
	if op := e.f.lastOp().GetPutServiceOffer(); op.GetMax() != 5 || op.GetApproval() != "none" {
		t.Fatalf("an offer without a maximum: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/services/offers", url.Values{"kind": {"group"}, "target": {"dev"}, "clear": {"on"}}, nil))
	if op := e.f.lastOp().GetPutServiceOffer(); op.GetTargetId() != "grp_dev" || !op.GetClear() {
		t.Fatalf("remove an offer: %v", e.f.lastOp())
	}

	// Bad forms change nothing.
	for _, bad := range []struct {
		path string
		form url.Values
	}{
		{"/services/gate", url.Values{"mode": {"on"}}},
		{"/services", url.Values{"name": {"wiki"}, "hosts": {"laptop"}, "ports": {"https"}}},
		{"/services", url.Values{"name": {"wiki"}, "hosts": {"nohost"}, "ports": {"443"}}},
		{"/services", url.Values{"name": {"wiki"}, "hosts": {"n1"}, "ports": {"443"}}}, // a server node
		{"/services", url.Values{"name": {"wiki"}, "hosts": {"laptop"}, "ports": {"443"}, "groups": {"nogroup"}}},
		{"/services", url.Values{"name": {""}, "hosts": {"laptop"}, "ports": {"443"}}},
		{"/services/dsv_gitlab/approve", url.Values{}}, // not pending
		{"/services/dsv_none/remove", url.Values{}},
		{"/services/offers", url.Values{"kind": {"user"}, "target": {"alice"}}},
		{"/services/offers", url.Values{"kind": {"profile"}, "target": {"noprofile"}}},
		{"/services/offers", url.Values{"kind": {"profile"}, "target": {"servers"}, "max": {"many"}}},
		{"/services/offers", url.Values{"kind": {"profile"}, "target": {"servers"}, "lifetime": {"soon"}}},
	} {
		if w := e.req("POST", bad.path, bad.form, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad form %s %v: %s", bad.path, bad.form, w.Header().Get("Location"))
		}
	}
	if w := e.req("POST", "/services/dsv_gitlab/delete", url.Values{}, nil); w.Code != 404 {
		t.Errorf("an unknown action: %d", w.Code)
	}
}

// TestServicesPageNeedsReadRole: a user without a read role does not get the page Services.
func TestServicesPageNeedsReadRole(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session, e.f.roles = true, []string{}
	if w := e.req("GET", "/services", nil, nil); w.Code == 200 {
		t.Fatalf("the page Services without a read role: %d", w.Code)
	}
}

// TestServiceIdentityRows (plan 61 §10): the page Devices lists the identities of the services after the devices,
// with the kind service and the host, and without the actions of a device; the topology lists them too.
func TestServiceIdentityRows(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/devices", nil, nil).Body.String()
	for _, want := range []string{"gitlab.laptop", "service gitlab of laptop", "10.87.0.40", "preview.phone",
		"service preview of phone"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Devices has no %q", want)
		}
	}
	if strings.Contains(body, `/devices/gitlab.laptop/`) || strings.Contains(body, `value="gitlab.laptop"><button`) {
		t.Error("an action of a device on an identity")
	}
	body = e.req("GET", "/devices?state=revoked", nil, nil).Body.String()
	if strings.Contains(body, "gitlab.laptop") {
		t.Error("an identity with the filter revoked")
	}
	body = e.req("GET", "/topology", nil, nil).Body.String()
	if !strings.Contains(body, "Services of devices") || !strings.Contains(body, "<td>gitlab.laptop</td><td>laptop</td>") {
		t.Error("the topology has no identities")
	}
}
