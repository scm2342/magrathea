package fsm

import (
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// repairRules returns the inbound rules of each host of the compiled state (the real path: statemodel.Model and the
// policy compiler) that name the certificate of the device, as "<host ID> <proto>/<port>", sorted.
func repairRules(t *testing.T, n *gkNet, device string) []string {
	t.Helper()
	c, err := compileState(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil {
		t.Fatal(err)
	}
	var cert string
	for _, h := range c.model.Hosts {
		if h.ID == device {
			cert = h.CertName
		}
	}
	if cert == "" {
		t.Fatalf("no certificate name of %s", device)
	}
	var out []string
	for id, hc := range c.out.Hosts {
		for _, r := range hc.Firewall.Inbound {
			if r.Host == cert {
				out = append(out, id+" "+r.Proto+"/"+r.Port)
			}
		}
	}
	slices.Sort(out)
	return out
}

func dest(kind, target, proto string, ports ...uint32) *raftv1.GatekeeperDestination {
	return &raftv1.GatekeeperDestination{TargetKind: kind, TargetId: target, Proto: proto, Ports: ports}
}

// TestGatekeeperDestinations (plan 79 §4.8, ADR-0105 item 9): a device with only gatekeeper causes reaches the
// destinations of the gatekeepers whose causes it has (the union), at their ports, and nothing else; a consent cause,
// an exemption, the end of the cause and the removal of a destination remove the rules; a free device and a
// destination of another gatekeeper get no rule.
func TestGatekeeperDestinations(t *testing.T) {
	n := newGkNet(t)
	dave := n.addUserV2("dave") // the device of dave is the destination of the second gatekeeper
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetUserState{UserId: dave.user, State: "active"}))))
	s := n.settings(n.managed)
	s.Destinations = []*raftv1.GatekeeperDestination{dest("device", n.bob.device, "tcp", 8443, 443, 443)}
	gk, _ := n.createGatekeeper("wonko", s)
	var ports string
	if err := n.db.QueryRow(`SELECT ports FROM gatekeeper_destinations WHERE gatekeeper_id = ?`, gk).Scan(&ports); err != nil ||
		ports != "443,8443" {
		t.Fatalf("the stored ports %q %v", ports, err)
	}
	if got := repairRules(t, n, n.carol.device); len(got) != 0 {
		t.Fatalf("a free device has repair rules: %v", got)
	}
	n.restrictRow(gk, n.carol.device)
	if !n.isRestricted(n.carol.device) {
		t.Fatal("carol is not restricted")
	}
	want := []string{n.bob.device + " tcp/443", n.bob.device + " tcp/8443"}
	if got := repairRules(t, n, n.carol.device); !slices.Equal(got, want) {
		t.Errorf("the rules of the restricted device: %v, want %v", got, want)
	}
	// The second gatekeeper with another destination: the union only with a cause of both.
	s2 := n.settings(n.managed)
	s2.Destinations = []*raftv1.GatekeeperDestination{dest("device", dave.device, "udp", 53)}
	gk2, _ := n.createGatekeeper("other", s2)
	if got := repairRules(t, n, n.carol.device); !slices.Equal(got, want) {
		t.Errorf("a destination of a gatekeeper without a cause: %v, want %v", got, want)
	}
	n.restrictRow(gk2, n.carol.device)
	union := append([]string{dave.device + " udp/53"}, want...)
	slices.Sort(union)
	if got := repairRules(t, n, n.carol.device); !slices.Equal(got, union) {
		t.Errorf("two gatekeepers: %v, want %v", got, union)
	}
	n.exec(`DELETE FROM device_restrictions WHERE gatekeeper_id = ?`, gk)
	if got := repairRules(t, n, n.carol.device); !slices.Equal(got, []string{dave.device + " udp/53"}) {
		t.Errorf("only the cause of the second gatekeeper: %v", got)
	}
	n.restrictRow(gk, n.carol.device)
	// A consent cause: no destination.
	n.exec(`UPDATE devices SET consent_restricted_ms = ? WHERE id = ?`, n.now, n.carol.device)
	if got := repairRules(t, n, n.carol.device); len(got) != 0 {
		t.Errorf("a device with the consent cause has repair rules: %v", got)
	}
	n.exec(`UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, n.carol.device)
	// An exemption: the device has its groups, and no repair rule.
	n.exec(`INSERT INTO device_exemptions VALUES (?, ?, ?, 'trip', 1)`, n.carol.device, int64(1)<<50, n.owner.user)
	if n.isRestricted(n.carol.device) {
		t.Fatal("an exempt device is restricted")
	}
	if got := repairRules(t, n, n.carol.device); len(got) != 0 {
		t.Errorf("an exempt device has repair rules: %v", got)
	}
	n.exec(`DELETE FROM device_exemptions`)
	// A device in the scope without a cause: nothing (bob's device is a destination, not in a scope).
	if got := repairRules(t, n, dave.device); len(got) != 0 {
		t.Errorf("a device without a cause has repair rules: %v", got)
	}
	// The removal of a destination (SetGatekeeper replaces the list; medium).
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: n.settings(n.managed)}),
		n.now)
	if err != nil || rv.Risk != RiskMedium {
		t.Fatalf("the removal of a destination: %v %v", rv, err)
	}
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: n.settings(n.managed)}))))
	if got := repairRules(t, n, n.carol.device); !slices.Equal(got, []string{dave.device + " udp/53"}) {
		t.Errorf("after the removal of the destination: %v", got)
	}
	// The revocation ends the causes and the destinations.
	mustApply(t, n.apply(n.cs(ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk2}))))
	if got := repairRules(t, n, n.carol.device); len(got) != 0 || !n.isRestricted(n.carol.device) {
		t.Errorf("after the revocation of the second gatekeeper: %v, restricted %v", got, n.isRestricted(n.carol.device))
	}
}

// TestGatekeeperDestinationChecks (plan 79 §4.8): the checks of the destinations, the class of a new destination and
// the refusal of a destination in a scope (G-14: carries-traffic), also by a later change of a group or a scope.
func TestGatekeeperDestinationChecks(t *testing.T) {
	n := newGkNet(t)
	bad := func(list []*raftv1.GatekeeperDestination, want string) {
		t.Helper()
		s := n.settings(n.managed)
		s.Destinations = list
		o := &raftv1.CreateGatekeeper{Id: newID(t, ids.Gatekeeper, n.f.now), Name: "wonko", PublicKey: make([]byte, 32),
			Settings: s}
		o.PublicKey[0] = 1
		wantReject(t, n.apply(n.csBad(ops(o))), want)
	}
	bob := n.bob.device
	nine := make([]*raftv1.GatekeeperDestination, 9)
	for i := range nine {
		nine[i] = dest("device", bob, "tcp", uint32(i+1))
	}
	bad(nine, "at most 8 destinations")
	bad([]*raftv1.GatekeeperDestination{dest("host", bob, "tcp", 443)}, "the kind is device or k8s-service")
	bad([]*raftv1.GatekeeperDestination{dest("device", "dev_x", "tcp", 443)}, "device ID")
	bad([]*raftv1.GatekeeperDestination{dest("device", newID(t, ids.Device, n.f.now), "tcp", 443)}, "does not exist")
	bad([]*raftv1.GatekeeperDestination{dest("k8s-service", bob, "tcp", 443)}, "Kubernetes Service ID")
	bad([]*raftv1.GatekeeperDestination{dest("k8s-service", newID(t, ids.Publication, n.f.now), "tcp", 443)},
		"does not exist")
	bad([]*raftv1.GatekeeperDestination{dest("device", bob, "icmp", 1)}, "tcp or udp")
	bad([]*raftv1.GatekeeperDestination{dest("device", bob, "tcp")}, "1 to 8 ports")
	bad([]*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 1, 2, 3, 4, 5, 6, 7, 8, 9)}, "1 to 8 ports")
	bad([]*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 0)}, "not in 1 to 65535")
	bad([]*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 65536)}, "not in 1 to 65535")
	bad([]*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 443), dest("device", bob, "tcp", 80)}, "two times")
	// G-14: a destination in the scope of this or of another gatekeeper.
	bad([]*raftv1.GatekeeperDestination{dest("device", n.carol.device, "tcp", 443)}, "carries-traffic")

	gk, _ := n.createGatekeeper("wonko", n.settings(n.managed))
	other := n.group("other")
	mustApply(t, n.apply(n.cs(ops(other))))
	s := n.settings(other.Id)
	s.Destinations = []*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 443)}
	gk2, _ := n.createGatekeeper("repair", s)
	// bob enters the scope of wonko: refused, in a change set of version 2 and of version 1.
	enter := ops(&raftv1.SetDeviceGroups{DeviceId: bob, GroupIds: []string{n.ops.Id, n.managed}})
	wantReject(t, n.apply(n.csBad(enter)), "carries-traffic")
	// The scope of wonko becomes ops (with bob): refused.
	wantReject(t, n.apply(n.csBad(ops(&raftv1.SetGatekeeper{GatekeeperId: gk, Settings: n.settings(n.ops.Id)}))),
		"carries-traffic")
	// A destination is not in a scope, so it has no cause.
	if n.isRestricted(bob) {
		t.Fatal("a destination is restricted")
	}
	// The class of SetGatekeeper: a new destination, a new port or another protocol is critical; the same list medium.
	risk := func(list ...*raftv1.GatekeeperDestination) Risk {
		t.Helper()
		st := n.settings(other.Id)
		st.Destinations = list
		rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetGatekeeper{GatekeeperId: gk2, Settings: st}), n.now)
		if err != nil {
			t.Fatal(err)
		}
		return rv.Risk
	}
	dave := n.addUserV2("dave")
	for name, c := range map[string]struct {
		list []*raftv1.GatekeeperDestination
		want Risk
	}{
		"the same":            {[]*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 443)}, RiskMedium},
		"none":                {nil, RiskMedium},
		"a new port":          {[]*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 443, 80)}, RiskCritical},
		"another protocol":    {[]*raftv1.GatekeeperDestination{dest("device", bob, "udp", 443)}, RiskCritical},
		"another destination": {[]*raftv1.GatekeeperDestination{dest("device", dave.device, "tcp", 443)}, RiskCritical},
	} {
		if got := risk(c.list...); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// The review of the mode required warns only without a destination.
	st := n.settings(other.Id)
	st.Mode, st.Destinations = "required", []*raftv1.GatekeeperDestination{dest("device", bob, "tcp", 443)}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetGatekeeper{GatekeeperId: gk2, Settings: st}), n.now)
	if err != nil || slices.ContainsFunc(rv.Warnings, func(w string) bool { return strings.Contains(w, "no destination") }) {
		t.Errorf("the review of a required gatekeeper with a destination: %v %v", rv, err)
	}
	// After the revocation of the gatekeeper of the destination, bob can enter the scope.
	mustApply(t, n.apply(n.cs(ops(&raftv1.RevokeGatekeeper{GatekeeperId: gk2}))))
	mustApply(t, n.apply(n.cs(enter)))
	if !slices.Contains(n.groupsOf(bob), "managed") {
		t.Errorf("bob after the revocation: %v", n.groupsOf(bob))
	}
}

// TestGatekeeperDestinationInScopeV1 (plan 79 §4.8, G-14): a change set of version 1 that puts a destination into a
// scope is refused too.
func TestGatekeeperDestinationInScopeV1(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob", "admin")
	g := n.group("managed")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetUserState{UserId: bob.user, State: "active"},
		&raftv1.SetUserState{UserId: n.owner.user, State: "active"}), nil)))
	key, _, _ := sign.GenerateEd25519()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateGatekeeper{Id: newID(t, ids.Gatekeeper, n.f.now),
		Name: "wonko", PublicKey: key.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: g.Id,
			Mode: "verdict", ExpiresMs: n.now + 86400_000,
			Destinations: []*raftv1.GatekeeperDestination{dest("device", bob.device, "tcp", 443)}}}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceGroups{DeviceId: bob.device,
		GroupIds: []string{g.Id}}), nil)), "carries-traffic")
}

// TestGatekeeperK8sDestination (plan 79 §4.8): a Kubernetes Service as a destination: the device of its proxy accepts
// the restricted device at the ports.
func TestGatekeeperK8sDestination(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	mustApply(t, n.putCluster(k))
	pub, proxy := n.enrolledProxy(n.newOperator(k.Id), k.Id, "gitlab")
	g := n.group("managed")
	mustApply(t, n.applyV2(ops(g, &raftv1.SetDeviceGroups{DeviceId: n.owner.device, GroupIds: []string{g.Id}},
		&raftv1.SetUserState{UserId: n.owner.user, State: "active"})))
	key, _, _ := sign.GenerateEd25519()
	gk := newID(t, ids.Gatekeeper, n.f.now)
	// The device of the proxy is not a destination of the kind device.
	wantReject(t, n.applyV2(ops(&raftv1.CreateGatekeeper{Id: gk, Name: "wonko", PublicKey: key.Public().Key,
		Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: g.Id, Mode: "verdict", ExpiresMs: n.now + 86400_000,
			Destinations: []*raftv1.GatekeeperDestination{dest("device", proxy, "tcp", 443)}}})), "k8s-service")
	mustApply(t, n.applyV2(ops(&raftv1.CreateGatekeeper{Id: gk, Name: "wonko", PublicKey: key.Public().Key,
		Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: g.Id, Mode: "verdict", ExpiresMs: n.now + 86400_000,
			Destinations: []*raftv1.GatekeeperDestination{dest("k8s-service", pub, "tcp", 443)}}})))
	n.exec(`INSERT INTO device_restrictions VALUES (?, ?, 'verdict', ?, 0, 'no-agent', '')`, n.owner.device, gk, n.now)
	c, err := compileState(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil {
		t.Fatal(err)
	}
	var cert string
	for _, h := range c.model.Hosts {
		if h.ID == n.owner.device {
			cert = h.CertName
			if !slices.Equal(h.Groups, []string{"mg:restricted"}) {
				t.Fatalf("the owner device is not restricted: %v", h.Groups)
			}
		}
	}
	var got []string
	for id, hc := range c.out.Hosts {
		for _, r := range hc.Firewall.Inbound {
			if r.Host == cert {
				got = append(got, id+" "+r.Proto+"/"+r.Port)
			}
		}
	}
	if !slices.Equal(got, []string{proxy + " tcp/443"}) {
		t.Errorf("the rules of the restricted device: %v", got)
	}
}
