package fsm

import (
	"context"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
)

// serviceHost enrolls an active device of a new profile; with capable, its agent reports the capability service-proxy.
func (n *adminNet) serviceHost(name string, capable bool) (string, string) {
	n.t.Helper()
	prf := n.addProfileToken("tok-"+name, "auto", 1)
	mustApply(n.t, n.apply(n.enroll("tok-"+name, name, nil)))
	var dev string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = ? AND state = 'active'`, name).Scan(&dev); err != nil {
		n.t.Fatal(err)
	}
	if capable {
		if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
			posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, dev, n.f.payload.GetNetworkId(), n.nodeID(),
			"device/consent\n"+devfeature.ServiceProxy); err != nil {
			n.t.Fatal(err)
		}
	}
	return dev, prf
}

// identities returns the identities of a service that are not removed: device name -> host number.
func (n *adminNet) identities(service string) map[string]int64 {
	n.t.Helper()
	rows, err := n.db.Query(`SELECT name, host_number FROM service_identities WHERE service_id = ? AND removed_ms IS NULL`,
		service)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var name string
		var host int64
		if err := rows.Scan(&name, &host); err != nil {
			n.t.Fatal(err)
		}
		out[name] = host
	}
	return out
}

// TestDeviceServices (plan 61 §4.1, §5, §6, ADR-0093): an admin defines a service on devices of a profile behind the
// gate; each host gets an identity <service>.<host> with an address that is held while the identity exists and until
// the end of its last certificate after it. Only a device of a profile whose agent reports service-proxy can be a host.
func TestDeviceServices(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	web1, _ := n.serviceHost("web1", true)
	web2, _ := n.serviceHost("web2", true)
	old, _ := n.serviceHost("old", false)
	n.addUser("carol")
	id := newID(t, ids.DeviceService, n.f.now)
	put := func(hosts ...string) *raftv1.PutService {
		return &raftv1.PutService{Id: id, Name: "gitlab", HostIds: slices.Sorted(slices.Values(hosts)),
			Ports: []uint32{443}}
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(put(web1)), nil)), "services of devices are off")

	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceServices{Mode: "on"}), nil)), "mode")
	gate := &raftv1.SetDeviceServices{Mode: ServicesProfiles}
	if rv, err := Preview(ctx, n.db, n.owner.user, ops(gate), n.f.now.UnixMilli()); err != nil || rv.Risk != RiskCritical {
		t.Fatalf("gate: risk %v, %v", rv.Risk, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(gate), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetDeviceServices().GetMode() != ServicesOff {
		t.Errorf("undo of the gate: %v", u)
	}

	for _, c := range []struct {
		op   *raftv1.PutService
		want string
	}{
		{&raftv1.PutService{Id: "dsv_x", Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443}}, "ID"},
		{&raftv1.PutService{Id: id, Name: "Git_Lab", HostIds: []string{web1}, Ports: []uint32{443}}, "DNS label"},
		{&raftv1.PutService{Id: id, Name: "gitlab", Ports: []uint32{443}}, "hosts"},
		{&raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}}, "ports"},
		{&raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443, 80}}, "sorted"},
		{&raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{0}}, "1 to 65535"},
		{put(n.owner.device), "not an active device of a profile"},
		{put(old), "does not report " + devfeature.ServiceProxy},
		{&raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
			ZoneNames: []string{"x.web2"}}, "at or below a host"},
		{&raftv1.PutService{Id: id, Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443},
			ZoneNames: []string{"carol"}}, "at or below a host or a login"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}

	add := put(web1)
	add.ZoneNames = []string{"git"}
	if rv, err := Preview(ctx, n.db, n.owner.user, ops(add), n.f.now.UnixMilli()); err != nil || rv.Risk != RiskHigh {
		t.Fatalf("PutService: risk %v, %v", rv.Risk, err)
	} else if later, err := Preview(ctx, n.db, n.owner.user, ops(add), n.f.now.UnixMilli()+1500); err != nil ||
		later.Effects.Hash() != rv.Effects.Hash() {
		// The apply comes after the review: the approvals sign the effects, so they must not depend on the time.
		t.Fatalf("PutService: the effects depend on the time: %v and %v, %v", rv.Effects.Hosts, later.Effects.Hosts, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(add), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetRemoveService().GetId() != id {
		t.Errorf("undo of a new service: %v", u)
	}
	got := n.identities(id)
	h1, ok := got["gitlab.web1"]
	if len(got) != 1 || !ok {
		t.Fatalf("identities %v", got)
	}
	var reuse int64
	if err := n.db.QueryRow(`SELECT reuse_after_ms FROM ip_allocations WHERE host_number = ? AND device_id IS NULL`,
		h1).Scan(&reuse); err != nil || reuse != math.MaxInt64 {
		t.Errorf("address of the identity: reuse %d, %v", reuse, err)
	}
	// The address is not given to a new device.
	if _, _, _, host := n.device("web1"); host == int(h1) {
		t.Errorf("identity and host have the same address %d", h1)
	}

	// The names (plan 61 §6): the device name of the identity and its subtree, and the zone name, are not free.
	for _, name := range []string{"gitlab.web1", "x.gitlab.web1", "git", "x.git"} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDNSRecord{Id: newID(t, ids.DNSRecord, n.f.now),
			Name: name, Type: "A", Value: "192.0.2.1", TtlS: 60}), nil)), "service of a device")
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RenameDevice{DeviceId: web1, Name: "web9"}), nil)),
		"hosts a service")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RenameDevice{DeviceId: old, Name: "git"}), nil)),
		"the name of a service")
	other := newID(t, ids.DeviceService, n.f.now)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: other, Name: "gitlab", HostIds: []string{web2},
		Ports: []uint32{22}}), nil)), "exists")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: other, Name: "wiki", HostIds: []string{web2},
		Ports: []uint32{22}, ZoneNames: []string{"git"}}), nil)), "not free")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: id, Name: "gitlab2", HostIds: []string{web1},
		Ports: []uint32{443}}), nil)), "does not change")

	// A second host, then without the first: the identity of the first ends; its address waits for the end of its
	// last certificate.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(put(web1, web2)), nil)))
	if got := n.identities(id); len(got) != 2 || got["gitlab.web1"] != h1 {
		t.Fatalf("two hosts: %v", got)
	}
	if u := n.lastUndo(); len(u) != 1 || len(u[0].GetPutService().GetHostIds()) != 1 ||
		len(u[0].GetPutService().GetZoneNames()) != 1 {
		t.Errorf("undo of a change: %v", u)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(put(web2)), nil)))
	if got := n.identities(id); len(got) != 1 || got["gitlab.web2"] == 0 {
		t.Fatalf("without web1: %v", got)
	}
	if err := n.db.QueryRow(`SELECT reuse_after_ms FROM ip_allocations WHERE host_number = ? AND device_id IS NULL`,
		h1).Scan(&reuse); err != nil || reuse <= n.f.now.UnixMilli() || reuse == math.MaxInt64 {
		t.Errorf("address of an ended identity: reuse %d, %v", reuse, err)
	}
	// The zone name went with the change (PutService replaces the list): the name is free again.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDNSRecord{Id: newID(t, ids.DNSRecord, n.f.now),
		Name: "git", Type: "A", Value: "192.0.2.1", TtlS: 60}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: other, Name: "wiki", HostIds: []string{web2},
		Ports: []uint32{22}, ZoneNames: []string{"git"}}), nil)), "not free")

	// The removal (risk class low): no undo; the names are free again.
	rm := &raftv1.RemoveService{Id: id}
	if rv, err := Preview(ctx, n.db, n.owner.user, ops(rm), n.f.now.UnixMilli()); err != nil || rv.Risk != RiskLow {
		t.Fatalf("RemoveService: risk %v, %v", rv.Risk, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(rm), nil)))
	if got := n.identities(id); len(got) != 0 {
		t.Errorf("after the removal: %v", got)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(rm), nil)), "no service")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(put(web2)), nil)), "removed")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDNSRecord{Id: newID(t, ids.DNSRecord, n.f.now),
		Name: "gitlab.web2", Type: "A", Value: "192.0.2.1", TtlS: 60}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RenameDevice{DeviceId: web1, Name: "web9"}), nil)))
}

// TestServiceGroups (plan 61 §7.1): the groups of a service and of an offer are destination-only: no user, device,
// node or profile has them, and no rule has them as a source.
func TestServiceGroups(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	web1, prf := n.serviceHost("web1", true)
	g, dev := n.group("share-git"), n.group("dev")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, dev, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
	svc := &raftv1.PutService{Id: newID(t, ids.DeviceService, n.f.now), Name: "gitlab", HostIds: []string{web1},
		Ports: []uint32{443}, Groups: []string{g.Id}}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(svc), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from group:dev to group:share-git " +
		"tcp/443\n"}), nil)))

	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetGroupMembers{GroupId: g.Id,
		UserIds: []string{n.owner.user}}), nil)), "group of a service")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetGroupMembers{GroupId: g.Id,
		DeviceIds: []string{n.owner.device}}), nil)), "group of a service")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from group:share-git to any " +
		"tcp/22\n"}), nil)), "destination-only")
	// The same for the groups of an offer.
	offer := &raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Groups: []string{dev.Id}, Max: 5,
		Approval: "admin"}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(offer), nil)), "the group dev of a service is a source")
}

// TestServiceOffers (plan 61 §4.2): the offer of a profile or a group, its limits, its risk class and its undo.
func TestServiceOffers(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	ctx := context.Background()
	_, prf := n.serviceHost("web1", true)
	g, team := n.group("share-dev"), n.group("team")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, team), nil)))
	day := (24 * time.Hour).Milliseconds()
	offer := func(kind, target string, edit func(*raftv1.PutServiceOffer)) *raftv1.PutServiceOffer {
		o := &raftv1.PutServiceOffer{TargetKind: kind, TargetId: target, Groups: []string{g.Id}, Max: 3,
			Approval: "admin"}
		if kind == "group" {
			o.LifetimeMs = day / 3
		}
		if edit != nil {
			edit(o)
		}
		return o
	}
	for _, c := range []struct {
		op   *raftv1.PutServiceOffer
		want string
	}{
		{offer("device", prf, nil), "target kind"},
		{offer("profile", "prf_x", nil), "does not exist"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.Own = true }), "only for the offer of a group"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.Max = 0 }), "max"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.Max = 101 }), "max"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.LifetimeMs = 31 * day }), "lifetime"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.LifetimeMs = 1000 }), "lifetime"},
		{offer("group", team.Id, func(o *raftv1.PutServiceOffer) { o.LifetimeMs = 0 }), "needs a lifetime"},
		{offer("group", team.Id, func(o *raftv1.PutServiceOffer) { o.ZoneNames = []string{"wiki"} }), "only for the offer of a profile"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.Approval = "auto" }), "approval"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.Groups = nil }), "needs a group"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.ZoneNames = []string{"b", "a"} }), "sorted"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.ZoneNames = []string{"a_b"} }), "pattern"},
		{offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.Clear = true }), "no other fields"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}
	o := offer("profile", prf, func(o *raftv1.PutServiceOffer) { o.ZoneNames = []string{"git-*", "wiki"} })
	if rv, err := Preview(ctx, n.db, n.owner.user, ops(o), n.f.now.UnixMilli()); err != nil || rv.Risk != RiskCritical {
		t.Fatalf("offer: risk %v, %v", rv.Risk, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(o), nil)))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetPutServiceOffer().GetClear() {
		t.Errorf("undo of a new offer: %v", u)
	}
	none := offer("group", team.Id, func(o *raftv1.PutServiceOffer) { o.Own, o.Groups, o.Approval = true, nil, "none" })
	rv, err := Preview(ctx, n.db, n.owner.user, ops(none), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskCritical || !strings.Contains(strings.Join(rv.Warnings, "\n"), "no approval") {
		t.Fatalf("offer without approval: risk %v, warnings %q, %v", rv.Risk, rv.Warnings, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(none), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer("profile", prf, nil)), nil)))
	if u := n.lastUndo(); len(u) != 1 || strings.Join(u[0].GetPutServiceOffer().GetZoneNames(), ",") != "git-*,wiki" ||
		u[0].GetPutServiceOffer().GetGroups()[0] != g.Id {
		t.Errorf("undo of a change: %v", u)
	}
	clear := &raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Clear: true}
	if rv, err := Preview(ctx, n.db, n.owner.user, ops(clear), n.f.now.UnixMilli()); err != nil || rv.Risk != RiskMedium {
		t.Fatalf("clear: risk %v, %v", rv.Risk, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(clear), nil)))
	var count int
	if err := n.db.QueryRow(`SELECT count(*) FROM service_offer_groups WHERE target_id = ?`, prf).Scan(&count); err != nil ||
		count != 0 {
		t.Errorf("groups of a cleared offer: %d, %v", count, err)
	}
}

// TestServiceDeleteGroup: the deletion of a group removes it from the services and the offers, and removes the offer
// of the group (else the rows stay, and no operation can remove the offer of a deleted group).
func TestServiceDeleteGroup(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	web1, prf := n.serviceHost("web1", true)
	g, team := n.group("share-x"), n.group("team")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, team, &raftv1.SetDeviceServices{Mode: ServicesAll}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutService{Id: newID(t, ids.DeviceService, n.f.now),
		Name: "gitlab", HostIds: []string{web1}, Ports: []uint32{443}, Groups: []string{g.Id}},
		&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Groups: []string{g.Id}, Max: 3, Approval: "admin"},
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: team.Id, Groups: []string{g.Id}, Max: 3,
			LifetimeMs: 3_600_000, Approval: "admin"}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteGroup{GroupId: g.Id},
		&raftv1.DeleteGroup{GroupId: team.Id}), nil)))
	var rows int
	if err := n.db.QueryRow(`SELECT (SELECT count(*) FROM service_groups) + (SELECT count(*) FROM service_offer_groups) +
		(SELECT count(*) FROM service_offers WHERE target_kind = 'group')`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("%d rows of the deleted groups stay (%v)", rows, err)
	}
}
