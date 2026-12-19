package fsm

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// keyedServiceHost enrolls a device of a new profile with a known device key and the capability service-proxy.
func (n *adminNet) keyedServiceHost(name string) (dev, profile string, key sign.Signer) {
	n.t.Helper()
	k, _, err := sign.GenerateEd25519()
	if err != nil {
		n.t.Fatal(err)
	}
	profile = n.addProfileToken("tok-"+name, "auto", 1)
	mustApply(n.t, n.apply(n.enroll("tok-"+name, name, func(p *raftv1.EnrollDevice) {
		p.SigningPubkey, dev = k.Public().Key, p.DeviceId
	})))
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, dev, n.f.payload.GetNetworkId(), n.nodeID(),
		devfeature.ServiceProxy); err != nil {
		n.t.Fatal(err)
	}
	return dev, profile, k
}

// serviceRequest is a SERVICE_REQUEST of the host, signed by key.
func (n *adminNet) serviceRequest(key sign.Signer, r *signv1.DeviceServiceRequest) []byte {
	n.t.Helper()
	r.Version, r.NetworkId = 1, n.f.payload.GetNetworkId()
	signed, err := sign.SignMessage(sign.PurposeServiceRequest, r, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_SERVICE_REQUEST,
		&raftv1.ServiceRequest{Request: signed})
}

// TestServiceRequest (plan 61 §4.2, §4.3, use 2): a device of a profile publishes, changes and removes services of its
// own inside the offer of its profile, with its device key: the gate, the offer, the groups, the names directly in the
// zone (inside the patterns at once, else an approval), the quota, the replay, the clock window and the rate of the
// state. The approval names the content; a service follows its offer.
func TestServiceRequest(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	web1, prf, key := n.keyedServiceHost("web1")
	share, other := n.group("share-web"), n.group("other")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, other), nil)))
	ts := n.now
	req := func(name string, ports []uint32, groups, zone []string) *signv1.DeviceServiceRequest {
		ts++
		return &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: ts, Name: name, Ports: ports, Groups: groups,
			ZoneNames: zone}
	}
	state := func(name string) (string, string) {
		t.Helper()
		var id, st string
		_ = n.db.QueryRow(`SELECT id, state FROM services WHERE name = ? AND source = 'device' ORDER BY created_ms DESC`,
			name).Scan(&id, &st)
		return id, st
	}
	web := []string{"share-web"}

	wantReject(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443}, web, nil))), "off")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	wantReject(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443}, web, nil))), "no service offer")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share.Id}, Max: 3, Approval: "none", ZoneNames: []string{"web*"}}), nil)))

	for _, c := range []struct {
		name string
		cmd  []byte
		want string
	}{
		{"another key", n.serviceRequest(n.owner.key, req("wiki", []uint32{443}, web, nil)), "signature"},
		{"another device", n.serviceRequest(n.owner.key, &signv1.DeviceServiceRequest{DeviceId: n.owner.device,
			TimeMs: ts + 100, Name: "x", Ports: []uint32{1}, Groups: web}), "devices of users are off"},
		{"a group outside the offer", n.serviceRequest(key, req("wiki", []uint32{443}, []string{"other"}, nil)),
			"not a group of the offer"},
		{"no group", n.serviceRequest(key, req("wiki", []uint32{443}, nil, nil)), "needs a group"},
		{"no port", n.serviceRequest(key, req("wiki", nil, web, nil)), "ports"},
		{"not a label", n.serviceRequest(key, req("Wiki", []uint32{443}, web, nil)), "DNS label"},
		{"a future time", n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: ts + 3600_000,
			Name: "wiki", Ports: []uint32{443}, Groups: web}), "clock"},
	} {
		t.Run(c.name, func(t *testing.T) { wantReject(t, n.apply(c.cmd), c.want) })
	}

	// A service inside the offer is active at once; the same request again is a replay.
	first := n.serviceRequest(key, req("wiki", []uint32{443}, web, nil))
	mustApply(t, n.apply(first))
	wiki, st := state("wiki")
	if st != "active" {
		t.Fatalf("wiki: %q", st)
	}
	if got := n.identities(wiki); len(got) != 1 || got["wiki.web1"] == 0 {
		t.Errorf("the identity of wiki: %v", got)
	}
	wantReject(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: ts,
		Name: "wiki", Ports: []uint32{443}, Groups: web})), "not later")
	// A name directly in the zone inside the patterns: active; outside: the service waits.
	mustApply(t, n.apply(n.serviceRequest(key, req("mail", []uint32{25, 587}, web, []string{"webmail"}))))
	if _, st := state("mail"); st != "active" {
		t.Errorf("mail: %q", st)
	}
	mustApply(t, n.apply(n.serviceRequest(key, req("shop", []uint32{443}, web, []string{"shop"}))))
	shop, st := state("shop")
	if st != "pending" {
		t.Errorf("shop: %q", st)
	}
	// The quota of the offer (3).
	wantReject(t, n.apply(n.serviceRequest(key, req("blog", []uint32{443}, web, nil))), "the offer permits 3")
	// A change of an active service can not add a name outside the patterns.
	wantReject(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443}, web, []string{"blog"}))), "needs an approval")
	mustApply(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443, 8443}, web, []string{"webwiki"}))))

	// The approval names the content that the approver saw.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveService{Id: shop, Ports: []uint32{443}}), nil)),
		"changed")
	approve := &raftv1.ApproveService{Id: shop, Ports: []uint32{443}, Groups: []string{share.Id},
		ZoneNames: []string{"shop"}}
	if rv, err := Preview(ctx, n.db, n.owner.user, ops(approve), n.f.now.UnixMilli()); err != nil || rv.Risk != RiskHigh {
		t.Errorf("ApproveService: risk %v, %v", rv.Risk, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(approve), nil)))
	if _, st := state("shop"); st != "active" {
		t.Errorf("shop after the approval: %q", st)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(approve), nil)), "waits")

	// A removal by the host.
	mustApply(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: ts + 1,
		Name: "mail", Remove: true})))
	ts++
	if _, st := state("mail"); st != "removed" {
		t.Errorf("mail after the removal: %q", st)
	}

	// The entitlement of wiki has the groups of the offer; without the offer the service stops.
	var identity string
	if err := n.db.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, wiki).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.serviceKeys(web1, key, identity, bytes.Repeat([]byte{7}, 32), n.now)))
	e, err := statemodel.Entitlement(ctx, n.db, identity)
	if err != nil || e == nil || !slices.Equal(e.GetGroups(), []string{policy.GroupDeviceService, "share-web"}) {
		t.Fatalf("the entitlement of wiki: %v %v", e, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Clear: true}), nil)))
	if e, err := statemodel.Entitlement(ctx, n.db, identity); err != nil || e != nil {
		t.Errorf("the entitlement without the offer: %v %v", e, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share.Id}, Max: 3, Approval: "admin"}), nil)))

	// The rate of the state: 10 applied requests of a host in one hour (a stop and a removal do not count, S-434).
	var res Result
	for i := range maxServiceRequests {
		if res = n.apply(n.serviceRequest(key, req("wiki", []uint32{443, uint32(9000 + i)}, web, nil))); res.Reason != "" {
			break
		}
	}
	wantReject(t, res, "at most 10")
	n.now += time.Hour.Milliseconds()
	ts = n.now
	mustApply(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443}, web, nil))))
	// With approval admin a new service waits.
	mustApply(t, n.apply(n.serviceRequest(key, req("blog", []uint32{443}, web, nil))))
	if _, st := state("blog"); st != "pending" {
		t.Errorf("blog with approval admin: %q", st)
	}
}

// TestServiceRequestUser (plan 61 §4.2, §7.2, §9, use 3): a device of a user publishes inside the union of the offers
// of the groups of its user. The name is <service>.<device>.<login>; own never waits, a group with approval admin
// waits; the lifetime of the offer and a shorter one; own in the model; stop, start without a new approval, the end
// and the removal after 30 days in the expiry step; a new group of an active service needs an approval; the gate
// mode profiles, a user without an offer and names directly in the zone are refused.
func TestServiceRequestUser(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	host, key := n.owner.device, n.owner.key
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, host, n.netID(), n.nodeID(), devfeature.ServiceProxy); err != nil {
		t.Fatal(err)
	}
	dev, share := n.group("dev"), n.group("share-dev")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(dev, share,
		&raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	ts := n.now
	req := func(name string, ports []uint32, groups []string, own bool, life time.Duration) *signv1.DeviceServiceRequest {
		ts++
		return &signv1.DeviceServiceRequest{DeviceId: host, TimeMs: ts, Name: name, Ports: ports, Groups: groups,
			Own: own, LifetimeMs: life.Milliseconds()}
	}
	row := func(name string) (id, state string, end int64) {
		t.Helper()
		_ = n.db.QueryRow(`SELECT id, state, end_ms FROM services WHERE name = ? AND source = 'device'
			ORDER BY created_ms DESC`, name).Scan(&id, &state, &end)
		return id, state, end
	}
	p3000 := []uint32{3000}
	// near: the end is the time of the entry plus d (the entry time is a few milliseconds after the test clock).
	near := func(end, from int64, d time.Duration) bool {
		return end >= from+d.Milliseconds() && end <= from+d.Milliseconds()+1000
	}

	wantReject(t, n.apply(n.serviceRequest(key, req("preview", p3000, nil, true, 0))), "devices of users are off")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceServices{Mode: ServicesAll}), nil)))
	wantReject(t, n.apply(n.serviceRequest(key, req("preview", p3000, nil, true, 0))), "no group of the user")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetGroupMembers{GroupId: dev.Id, UserIds: []string{n.owner.user}},
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: dev.Id, Groups: []string{share.Id}, Own: true, Max: 2,
			LifetimeMs: (8 * time.Hour).Milliseconds(), Approval: "admin"}), nil)))
	for _, c := range []struct {
		name string
		r    *signv1.DeviceServiceRequest
		want string
	}{
		{"no audience", req("preview", p3000, nil, false, 0), "a group of the offer or the audience own"},
		{"too long", req("preview", p3000, nil, true, 9*time.Hour), "longer than the offer"},
		{"too short", req("preview", p3000, nil, true, time.Minute), "at least"},
		{"a name in the zone", &signv1.DeviceServiceRequest{DeviceId: host, TimeMs: ts + 50, Name: "preview",
			Ports: p3000, Own: true, ZoneNames: []string{"preview"}}, "no names directly in the zone"},
		{"stop of nothing", &signv1.DeviceServiceRequest{DeviceId: host, TimeMs: ts + 60, Name: "preview", Stop: true},
			"no service"},
	} {
		t.Run(c.name, func(t *testing.T) { wantReject(t, n.apply(n.serviceRequest(key, c.r)), c.want) })
	}
	ts += 100

	// own only: active at once, without an approval, with the lifetime of the offer; the name has the login.
	start := n.now
	mustApply(t, n.apply(n.serviceRequest(key, req("preview", p3000, nil, true, 0))))
	preview, st, end := row("preview")
	if st != "active" || !near(end, start, 8*time.Hour) {
		t.Fatalf("preview: %q, end %d (start %d)", st, end, start)
	}
	if got := n.identities(preview); len(got) != 1 || got["preview.owner-laptop.alice"] == 0 {
		t.Errorf("the identity of preview: %v", got)
	}
	// own is in the model: the identity has only mg:device-service, and the rule from u:alice.
	m, err := statemodel.Model(ctx, n.db, n.netID(), "home.internal", 4242)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, h := range m.Hosts {
		if h.Service == preview {
			found = true
			if h.OwnUser != "alice" || !slices.Equal(h.OwnPorts, p3000) ||
				!slices.Equal(h.Groups, []string{policy.GroupDeviceService}) {
				t.Errorf("the identity of preview in the model: %+v", h)
			}
		}
	}
	if !found {
		t.Error("the identity of preview is not in the model")
	}
	// A group of the offer with approval admin: the service waits; the approval sets the requested lifetime.
	mustApply(t, n.apply(n.serviceRequest(key, req("demo", p3000, []string{"share-dev"}, true, 2*time.Hour))))
	demo, st, _ := row("demo")
	if st != "pending" {
		t.Errorf("demo: %q", st)
	}
	wantReject(t, n.apply(n.serviceRequest(key, req("third", p3000, nil, true, 0))), "the offer permits 2")
	n.now += time.Minute.Milliseconds()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveService{Id: demo, Ports: p3000,
		Groups: []string{share.Id}}), nil)))
	if _, st, end := row("demo"); st != "active" || !near(end, n.now, 2*time.Hour) {
		t.Errorf("demo after the approval: %q, end %d", st, end)
	}
	// A new group of an active service needs an approval.
	wantReject(t, n.apply(n.serviceRequest(key, req("preview", p3000, []string{"share-dev"}, true, 0))),
		"a new group needs an approval")

	// Stop: the service keeps its identity and its address, and leaves the model; start: active, a new end.
	mustApply(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: host, TimeMs: ts + 1,
		Name: "preview", Stop: true})))
	ts++
	if _, st, _ := row("preview"); st != "stopped" {
		t.Errorf("preview after the stop: %q", st)
	}
	if got := n.identities(preview); len(got) != 1 {
		t.Errorf("the identity after the stop: %v", got)
	}
	n.now += time.Hour.Milliseconds()
	ts = max(ts, n.now)
	mustApply(t, n.apply(n.serviceRequest(key, req("preview", p3000, nil, true, time.Hour))))
	if _, st, end := row("preview"); st != "active" || !near(end, n.now, time.Hour) {
		t.Errorf("preview after the start: %q, end %d", st, end)
	}

	// The expiry step: after the end the service is stopped; 30 days later it is removed.
	mustApply(t, n.apply(n.expiryStep(n.now+2*time.Hour.Milliseconds())))
	if _, st, _ := row("preview"); st != "stopped" {
		t.Errorf("preview after its end: %q", st)
	}
	mustApply(t, n.apply(n.expiryStep(n.now+31*24*time.Hour.Milliseconds())))
	if _, st, _ := row("preview"); st != "removed" {
		t.Errorf("preview 30 days after its end: %q", st)
	}
	if got := n.identities(preview); len(got) != 0 {
		t.Errorf("the identity after the removal: %v", got)
	}
}

// TestServiceOldCollision (S-431, SR-2026-12-19): a host whose name is a login (an old collision from before the gate
// of question 520) can not have a service: its identity would get the certificate name of a device of the user, and
// the compile of the network would fail. A new login with the name of a host of a service is refused too.
func TestServiceOldCollision(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	web1, prf, key := n.keyedServiceHost("web1")
	share := n.group("share-web")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share.Id}, Max: 3, Approval: "none"}), nil)))
	var login string
	if err := n.db.QueryRow(`SELECT login FROM users WHERE id = ?`, n.owner.user).Scan(&login); err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.Exec(`UPDATE devices SET name = ? WHERE id = ?`, login, web1); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: n.now + 1,
		Name: "owner-laptop", Ports: []uint32{443}, Groups: []string{"share-web"}})), "login")
	if _, err := compileState(ctx, n.db, n.netID()); err != nil {
		t.Fatalf("compile after the request: %v", err)
	}
	// The other order: a host with a service, then a new login with the name of the host.
	if _, err := n.db.Exec(`UPDATE devices SET name = 'web1' WHERE id = ?`, web1); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: n.now + 2,
		Name: "wiki", Ports: []uint32{443}, Groups: []string{"share-web"}})))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "web1",
		DisplayName: "web1"}), nil)), `"web1"`)
}

// TestServiceStopAfterLimit (S-434, SR-2026-12-19): the limit of the requests of a host in one hour does not refuse a
// stop or a removal (the safe direction).
func TestServiceStopAfterLimit(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	web1, prf, key := n.keyedServiceHost("web1")
	share := n.group("share-web")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share.Id}, Max: 3, Approval: "none"}), nil)))
	ts := n.now
	req := func(r *signv1.DeviceServiceRequest) []byte {
		ts++
		r.DeviceId, r.TimeMs = web1, ts
		return n.serviceRequest(key, r)
	}
	for i := range maxServiceRequests {
		mustApply(t, n.apply(req(&signv1.DeviceServiceRequest{Name: "wiki", Ports: []uint32{uint32(3000 + i)},
			Groups: []string{"share-web"}})))
	}
	wantReject(t, n.apply(req(&signv1.DeviceServiceRequest{Name: "other", Ports: []uint32{443},
		Groups: []string{"share-web"}})), "at most")
	mustApply(t, n.apply(req(&signv1.DeviceServiceRequest{Name: "wiki", Stop: true})))
	var state string
	_ = n.db.QueryRow(`SELECT state FROM services WHERE name = 'wiki' AND source = 'device'`).Scan(&state)
	if state != "stopped" {
		t.Fatalf("state %s after the stop, want stopped", state)
	}
	wantReject(t, n.apply(req(&signv1.DeviceServiceRequest{Name: "wiki", Ports: []uint32{443},
		Groups: []string{"share-web"}})), "at most")
	mustApply(t, n.apply(req(&signv1.DeviceServiceRequest{Name: "wiki", Remove: true})))
}

// TestServiceGateProfiles (S-435, SR-2026-12-19): with the gate profiles, the services of the devices of users are not
// in the model and get no certificate, also the services that were active before the change of the gate.
func TestServiceGateProfiles(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	host, key := n.owner.device, n.owner.key
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, host, n.netID(), n.nodeID(), devfeature.ServiceProxy); err != nil {
		t.Fatal(err)
	}
	dev := n.group("dev")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(dev, &raftv1.SetDeviceServices{Mode: ServicesAll}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetGroupMembers{GroupId: dev.Id, UserIds: []string{n.owner.user}},
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: dev.Id, Own: true, Max: 2,
			LifetimeMs: (8 * time.Hour).Milliseconds(), Approval: "admin"}), nil)))
	mustApply(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: host, TimeMs: n.now + 1,
		Name: "preview", Ports: []uint32{3000}, Own: true})))
	var ident string
	_ = n.db.QueryRow(`SELECT id FROM service_identities`).Scan(&ident)
	if _, err := n.db.Exec(`UPDATE service_identities SET nebula_pubkey = randomblob(32) WHERE id = ?`, ident); err != nil {
		t.Fatal(err)
	}
	in := func() bool {
		m, err := statemodel.Model(ctx, n.db, n.netID(), "home.internal", 4242)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(m.Hosts, func(h policy.Host) bool { return h.ID == ident })
	}
	if !in() {
		t.Fatal("not in the model with the gate all")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	e, err := statemodel.Entitlement(ctx, n.db, ident)
	if err != nil {
		t.Fatal(err)
	}
	if in() || e != nil {
		t.Errorf("gate profiles: the service of the device of a user is in the model: %v, entitlement: %v", in(), e != nil)
	}
}

// TestServiceAddressHold (S-436, SR-2026-12-19): the address of an ended identity is held at least for the lifetime
// of a certificate of the identity (the operational lifetime of the profile of its host).
func TestServiceAddressHold(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	web1, prf, key := n.keyedServiceHost("web1")
	share := n.group("share-web")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share.Id}, Max: 3, Approval: "none"}), nil)))
	if _, err := n.db.Exec(`UPDATE profiles SET outage_budget_ms = ? WHERE id = ?`,
		(7 * 24 * time.Hour).Milliseconds(), prf); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: n.now + 1,
		Name: "wiki", Ports: []uint32{443}, Groups: []string{"share-web"}})))
	var ident string
	var hostNo int64
	_ = n.db.QueryRow(`SELECT id, host_number FROM service_identities`).Scan(&ident, &hostNo)
	if _, err := n.db.Exec(`UPDATE service_identities SET nebula_pubkey = randomblob(32) WHERE id = ?`, ident); err != nil {
		t.Fatal(err)
	}
	e, err := statemodel.Entitlement(ctx, n.db, ident)
	if err != nil || e == nil {
		t.Fatalf("entitlement: %v %v", e, err)
	}
	mustApply(t, n.apply(n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: n.now + 2,
		Name: "wiki", Remove: true})))
	var reuse int64
	_ = n.db.QueryRow(`SELECT reuse_after_ms FROM ip_allocations WHERE host_number = ?`, hostNo).Scan(&reuse)
	if hold := reuse - n.now; hold < e.GetMaxLifetimeMs() {
		t.Errorf("the address is held %v, a certificate lives %v", time.Duration(hold)*time.Millisecond,
			time.Duration(e.GetMaxLifetimeMs())*time.Millisecond)
	}
}
