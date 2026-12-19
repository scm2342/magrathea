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
			TimeMs: ts + 100, Name: "x", Ports: []uint32{1}, Groups: web}), "of a profile"},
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

	// The rate of the state: 10 applied requests of a host in one hour (5 so far).
	for i := range 5 {
		mustApply(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443, uint32(9000 + i)}, web, nil))))
	}
	wantReject(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443}, web, nil))), "at most 10")
	n.now += time.Hour.Milliseconds()
	ts = n.now
	mustApply(t, n.apply(n.serviceRequest(key, req("wiki", []uint32{443}, web, nil))))
	// With approval admin a new service waits.
	mustApply(t, n.apply(n.serviceRequest(key, req("blog", []uint32{443}, web, nil))))
	if _, st := state("blog"); st != "pending" {
		t.Errorf("blog with approval admin: %q", st)
	}
}
