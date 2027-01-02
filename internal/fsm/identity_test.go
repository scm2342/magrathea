package fsm

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"strconv"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// The default bound of a device (plan 77 §4.2): SignedValidity of the default outage budget plus the operational
// lifetime of it.
var defaultIdentityBound = statemodel.SignedValidity(pki.DefaultOutageBudget).Milliseconds() +
	pki.OperationalLifetime(pki.DefaultOutageBudget).Milliseconds()

// shortEnd is the end of a reduction at the time of the state t with the default bound and no lost bound.
func shortEnd(t int64) int64 {
	return t + timeToleranceMs + defaultIdentityBound + clockToleranceMs + timeToleranceMs
}

// reductions returns the reductions of the subject: the group name and the end.
func (n *testNet) reductions(subject string) map[string]int64 {
	n.t.Helper()
	rows, err := n.db.Query(`SELECT group_name, end_ms FROM identity_reductions WHERE subject_id = ?`, subject)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var g string
		var end int64
		if err := rows.Scan(&g, &end); err != nil {
			n.t.Fatal(err)
		}
		out[g] = end
	}
	return out
}

func (n *testNet) stateTime() int64 {
	n.t.Helper()
	t, err := StateTime(ctx, n.db)
	if err != nil {
		n.t.Fatal(err)
	}
	return t
}

// sealTime is the seal time of the last entry (the time for the ends, boundedSealTime).
func (n *testNet) sealTime() int64 { return n.now + n.seals }

func (n *testNet) warmUpEnd() int64 {
	n.t.Helper()
	from, err := IdentityCertFrom(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil {
		n.t.Fatal(err)
	}
	return from
}

// cs is a change set of the owner (version 2, with a step-up).
func (n *adminNet) cs(list []*raftv1.Operation) []byte {
	n.t.Helper()
	return n.changeSetV2(n.owner, list, v2{stepUp: true})
}

// tick applies two entries at the time ms: the first one sets the time of the state, the second one runs with it
// (the removal by the time of the state).
func (n *adminNet) tick(ms int64) {
	n.t.Helper()
	n.now = ms
	for range 2 {
		mustApply(n.t, n.apply(n.cs(ops(n.group(fmt.Sprintf("tick-%d", n.index))))))
	}
}

// identityNet is an admin network with the gate services/identity-cert, after the warm-up (the lost bound of the start
// ended), a user bob with a device in the group ops.
type identityNet struct {
	*adminNet
	bob   party
	ops   *raftv1.CreateGroup
	fakes int // the number of the reductions of fakeReductions
}

func newIdentityNet(t testing.TB) *identityNet {
	t.Helper()
	n := &identityNet{adminNet: newAdminNet(t)}
	n.enableAll()
	n.bob = n.addUser("bob", "admin")
	n.ops = n.group("ops")
	mustApply(t, n.apply(n.cs(ops(n.ops,
		&raftv1.SetDeviceGroups{DeviceId: n.bob.device, GroupIds: []string{n.ops.Id}}))))
	n.tick(n.warmUpEnd() + 3600_000)
	return n
}

// TestIdentityGateStartNewNetwork: the version report of the node is the first sealed entry of a new network, before
// the state has a time. The warm-up starts at the time of this entry, not at 0 (then it ended in 1970).
func TestIdentityGateStartNewNetwork(t *testing.T) {
	n := &adminNet{testNet: newNet(t)}
	if at := n.stateTime(); at != 0 {
		t.Fatalf("the time of a new state is %d, want 0", at)
	}
	node := n.f.manifest.GetNodes()[0].GetId()
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.60.0",
		Features: Features()})))
	life := pki.OperationalLifetime(pki.DefaultOutageBudget).Milliseconds()
	want := n.stateTime() + timeToleranceMs + entitlementLimitMs + life + clockToleranceMs + timeToleranceMs
	if n.warmUpEnd() != want {
		t.Errorf("the end of the warm-up %d, want %d", n.warmUpEnd(), want)
	}
}

// TestIdentityGateStart (plan 77 §4.2, §4.5): before the gate nothing is recorded; the enable writes the shadow of each
// subject and the end of the warm-up: B = T + V + L + the tolerances, V = EntitlementLimit
// (the state can not show that no setting became smaller).
func TestIdentityGateStart(t *testing.T) {
	n := newAdminNet(t)
	g := n.group("ops")
	mustApply(t, n.apply(n.cs(ops(g, &raftv1.SetDeviceGroups{DeviceId: n.owner.device,
		GroupIds: []string{g.Id}}))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.owner.device}))))
	for _, table := range []string{"identity_reductions", "identity_shadow", "identity_bounds", "identity_dirty"} {
		if c := count(t, n.db, table); c != 0 {
			t.Errorf("before the gate: %d rows in %s", c, table)
		}
	}
	if from := n.warmUpEnd(); from != 0 {
		t.Errorf("before the gate: the end of the warm-up %d", from)
	}
	n.enableAll() // recordEnabled opens the gate
	at := n.sealTime()
	if c := count(t, n.db, "identity_shadow"); c != 1 {
		t.Errorf("the shadow after the gate: %d rows, want 1 (the device of the owner)", c)
	}
	life := pki.OperationalLifetime(pki.DefaultOutageBudget).Milliseconds()
	if want := at + timeToleranceMs + entitlementLimitMs + life + clockToleranceMs + timeToleranceMs; n.warmUpEnd() != want {
		t.Errorf("the end of the warm-up %d, want %d", n.warmUpEnd(), want)
	}
}

// TestIdentityGateStartFeatureLack (plan 77 §4.2): the gate also opens in featureLack (a node without the feature goes
// away, no report follows), and a stored signature with a time ahead does not make the warm-up longer (§4.5, S-691).
func TestIdentityGateStartFeatureLack(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(featureIdentityCert, FeatureFixes060)
	if on := identityGateOn(n.db); on {
		t.Fatal("the gate is open with an old node")
	}
	// A voter with its clock ahead: the stored end is after T + V.
	e, err := statemodel.Entitlement(ctx, n.db, n.owner.device)
	if err != nil {
		t.Fatal(err)
	}
	e.VoterId, e.TimeMs = n.nodeID(), n.now+40*24*3600_000
	e.ValidUntilMs = e.TimeMs + 3600_000
	mustApply(t, n.apply(n.entitlements(n.f.node, e)))
	n.exec(`UPDATE nodes SET state = 'removed' WHERE id = 'nod_old01'`)
	mustApply(t, n.apply(n.cs(ops(n.group("any-change")))))
	at := n.sealTime()
	if !identityGateOn(n.db) {
		t.Fatal("the gate did not open in featureLack")
	}
	if c := count(t, n.db, "identity_shadow"); c != 1 {
		t.Errorf("the shadow after the gate: %d rows", c)
	}
	life := pki.OperationalLifetime(pki.DefaultOutageBudget).Milliseconds()
	if want := at + timeToleranceMs + entitlementLimitMs + life + clockToleranceMs + timeToleranceMs; n.warmUpEnd() != want {
		t.Errorf("the end of the warm-up %d, want %d (not the stored end)", n.warmUpEnd(), want)
	}
}

// TestIdentityReductions (plan 77 §4.2): each reduction of the rule table through FSM.Apply, with the record of the
// whole subject or of the group.
func TestIdentityReductions(t *testing.T) {
	for _, c := range []struct {
		name  string
		edit  func(n *identityNet) []byte
		group string // "": the whole subject
	}{
		{"a removed group", func(n *identityNet) []byte {
			return n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.bob.device}))
		}, "ops"},
		{"a deleted group", func(n *identityNet) []byte {
			return n.cs(ops(&raftv1.DeleteGroup{GroupId: n.ops.Id}))
		}, "ops"},
		{"a group removed from the owner", func(n *identityNet) []byte {
			mustApply(n.t, n.apply(n.cs(ops(&raftv1.SetGroupMembers{GroupId: n.ops.Id,
				UserIds: []string{n.bob.user}}))))
			return n.cs(ops(&raftv1.SetGroupMembers{GroupId: n.ops.Id}))
		}, "ops"},
		{"a rename", func(n *identityNet) []byte {
			return n.cs(ops(&raftv1.RenameDevice{DeviceId: n.bob.device, Name: "bob-laptop"}))
		}, ""},
		{"a rotated key", func(n *identityNet) []byte {
			next, _, _ := sign.GenerateEd25519()
			nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
			return n.rotation(n.bob.device, &signv1.RotateDeviceKeys{Version: 1, DeviceId: n.bob.device, KeyEpoch: 1,
				NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: next.Public().Key, TimeMs: n.now},
				n.now, n.bob.key, next)
		}, ""},
		{"the suspension", func(n *identityNet) []byte {
			return n.cs(ops(&raftv1.SetDeviceState{DeviceId: n.bob.device, State: "suspended"}))
		}, ""},
		{"the revocation", func(n *identityNet) []byte {
			return n.cs(ops(&raftv1.SetDeviceState{DeviceId: n.bob.device, State: "revoked"}))
		}, ""},
		{"the local revocation", func(n *identityNet) []byte {
			r, _ := sign.SignMessage(sign.PurposeRevokeLocal, &raftv1.LocalRevocation{Version: 1, DeviceId: n.bob.device,
				UserId: n.owner.user, TimeMs: n.now}, n.owner.key)
			s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RevokeDeviceLocal{Revocation: r}, n.f.node)
			data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_LOCAL,
				Payload: s.Body, Signer: n.nodeID(), Signatures: s.Signatures})
			return data
		}, ""},
		{"the disable of the owner", func(n *identityNet) []byte {
			return n.cs(ops(&raftv1.SetUserState{UserId: n.bob.user, State: "disabled"}))
		}, ""},
		{"the removal of the owner (another login)", func(n *identityNet) []byte {
			mustApply(n.t, n.apply(n.cs(ops(&raftv1.SetUserRoles{UserId: n.bob.user}))))
			return n.cs(ops(&raftv1.RemoveUser{UserId: n.bob.user}))
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newIdentityNet(t)
			data := c.edit(n)
			at := n.stateTime()
			mustApply(t, n.apply(data))
			got := n.reductions(n.bob.device)
			end, ok := got[c.group]
			if !ok || len(got) != 1 {
				t.Fatalf("the reductions %v, want only %q", got, c.group)
			}
			if end < shortEnd(at) {
				t.Errorf("the end %d, before %d", end, shortEnd(at))
			}
		})
	}
}

// TestIdentityNoReduction (plan 77 §4.2): the changes that are not a reduction, in both directions.
func TestIdentityNoReduction(t *testing.T) {
	n := newIdentityNet(t)
	dev := n.bob.device
	dev2 := n.group("dev")
	gw := n.route("office", []string{"192.168.10.0/24"}, dev)
	steps := []struct {
		name string
		data func() []byte
	}{
		{"an added group", func() []byte {
			return n.cs(ops(dev2, &raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{n.ops.Id, dev2.Id}}))
		}},
		{"an unsafe network", func() []byte { return n.cs(ops(gw)) }},
		{"no unsafe network", func() []byte { return n.cs(ops(&raftv1.DeleteRoute{Id: gw.Id})) }},
		{"a shorter staleness", func() []byte {
			return n.cs(ops(&raftv1.SetReplicaStaleness{MaxStalenessMs: 3600_000}))
		}},
		{"a suspension", func() []byte {
			return n.cs(ops(&raftv1.SetDeviceState{DeviceId: dev, State: "suspended"}))
		}},
	}
	for _, s := range steps {
		mustApply(t, n.apply(s.data()))
		if s.name == "a suspension" {
			break
		}
		if got := n.reductions(dev); len(got) != 0 {
			t.Fatalf("%s: the reductions %v", s.name, got)
		}
	}
	// suspended → active is not one (the old content has no mg:member).
	before := n.reductions(dev)
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceState{DeviceId: dev, State: "active"}))))
	if got := n.reductions(dev); len(got) != len(before) || got[""] != before[""] {
		t.Errorf("suspended → active: %v, before %v", got, before)
	}

	// pending → active and the promotion of an auto-restricted device.
	for _, mode := range []string{"approval", "auto-restricted"} {
		prf := n.profile("p-"+mode, n.ops.Id)
		prf.ApprovalMode = mode
		tok := n.token("t-"+mode, "profile", prf.Id, mode, 1)
		mustApply(t, n.apply(n.cs(ops(prf, tok))))
		var id string
		mustApply(t, n.apply(n.enroll("t-"+mode, "d-"+mode, func(p *raftv1.EnrollDevice) { id = p.DeviceId })))
		mustApply(t, n.apply(n.cs(ops(&raftv1.ApproveDevice{DeviceId: id}))))
		if got := n.reductions(id); len(got) != 0 {
			t.Errorf("%s: the approval gave the reductions %v", mode, got)
		}
		// A lifetime: the outage budget of the profile, longer and shorter.
		for _, budget := range []int64{7200_000, 1800_000} {
			p := proto.Clone(prf).(*raftv1.PutProfile)
			p.OutageBudgetMs = budget
			mustApply(t, n.apply(n.cs(ops(p))))
			if got := n.reductions(id); len(got) != 0 {
				t.Errorf("%s: the outage budget %d gave the reductions %v", mode, budget, got)
			}
		}
	}
}

// TestIdentityTokenAndLease (plan 77 §4.2, question 660): a group removed from the profile of a token, a revoked token,
// a host number that left a lease, and the commit of a queued device (its end covers the signatures of its token).
func TestIdentityTokenAndLease(t *testing.T) {
	n := newIdentityNet(t)
	kiosks := n.group("kiosks")
	prf := n.profile("kiosk", kiosks.Id)
	tok := n.token("kiosk token", "profile", prf.Id, "auto", 0)
	mustApply(t, n.apply(n.cs(ops(kiosks, prf, tok))))
	var dev string
	mustApply(t, n.apply(n.enroll("kiosk token", "kiosk-1", func(p *raftv1.EnrollDevice) { dev = p.DeviceId })))
	// A signature of the token with a longer end (stored before the gate of S-691): the queued device keeps its row
	// until its end.
	e := n.signature(tok.Id, n.now)
	mustApply(t, n.apply(n.entitlements(n.f.node, e)))
	e.ValidUntilMs = n.now + 5*24*3600_000
	n.exec(`UPDATE entitlement_signatures SET valid_until_ms = ? WHERE subject_id = ?`, e.ValidUntilMs, tok.Id)

	at := n.stateTime()
	p := proto.Clone(prf).(*raftv1.PutProfile)
	p.GroupIds = nil
	mustApply(t, n.apply(n.cs(ops(p))))
	if got := n.reductions(tok.Id); got["kiosks"] < shortEnd(at) || len(got) != 1 {
		t.Errorf("the token after the removal of a group of its profile: %v", got)
	}
	if got := n.reductions(dev); got["kiosks"] < shortEnd(at) || len(got) != 1 {
		t.Errorf("the device of the profile: %v", got)
	}
	tokenEnd := e.ValidUntilMs + e.GetMaxLifetimeMs() + clockToleranceMs + timeToleranceMs
	if got := n.reductions(tok.Id); got["kiosks"] != tokenEnd {
		t.Errorf("the end of the token %d, want %d (its stored signature)", got["kiosks"], tokenEnd)
	}

	// The lease of the node: a released host number.
	mustApply(t, n.apply(n.leaseOf(4)))
	hosts, err := column(ctx, n.db, `SELECT host_number FROM ip_leases ORDER BY host_number`)
	if err != nil || len(hosts) == 0 {
		t.Fatalf("the lease: %v %v", hosts, err)
	}
	lease := statemodel.LeasePrefix + n.nodeID()
	host := func(s string) uint32 {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(v)
	}
	h := host(hosts[0])
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RELEASE_LEASE_HOST,
		&raftv1.ReleaseLeaseHost{Released: []uint32{h}})))
	if got := n.reductions(lease); got[statemodel.HostReductionPrefix+hosts[0]] < shortEnd(at) || len(got) != 1 {
		t.Errorf("the lease after a release: %v", got)
	}
	// The commit of a queued device from the lease: the whole device until the end of the token.
	queued := hosts[1]
	h = host(queued)
	var qdev string
	mustApply(t, n.apply(n.cs(ops(&raftv1.PutProfile{Id: prf.Id, Name: prf.Name, OutageBudgetMs: prf.OutageBudgetMs,
		BootstrapLifetimeMs: prf.BootstrapLifetimeMs, ApprovalMode: "auto", GroupIds: []string{kiosks.Id}, Flags: prf.Flags}))))
	mustApply(t, n.apply(n.enroll("kiosk token", "queued", func(p *raftv1.EnrollDevice) {
		qdev = p.DeviceId
		p.Ip4, p.Ip6 = hostIP4(t, n.adminNet, h), hostIP6(t, n.adminNet, h)
	})))
	if got := n.reductions(qdev); got[""] < tokenEnd || len(got) != 1 {
		t.Errorf("the queued device after its commit: %v, want the whole device until %d", got, tokenEnd)
	}
	if got := n.reductions(lease); got[statemodel.HostReductionPrefix+queued] == 0 {
		t.Errorf("the lease after the commit: %v", got)
	}

	// A revoked token.
	mustApply(t, n.apply(n.cs(ops(&raftv1.RevokeToken{TokenId: tok.Id}))))
	if got := n.reductions(tok.Id); got[""] == 0 {
		t.Errorf("the revoked token: %v", got)
	}
}

// TestIdentityEnds (plan 77 §4.2): the end with max_replica_staleness on and off, a signature that only a refused
// batch has, a later setting does not make an end shorter, a smaller bound keeps the old one for the lost signatures,
// and the removal at the time of the state.
func TestIdentityEnds(t *testing.T) {
	n := newIdentityNet(t)
	dev := n.bob.device
	again := func() int64 { // add ops again and remove it: a new reduction of ops
		n.t.Helper()
		mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{n.ops.Id}}))))
		mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
		return n.sealTime()
	}
	// On (the default): the short end, from the shadow (no stored signature).
	at := again()
	if end := n.reductions(dev)["ops"]; end != shortEnd(at) {
		t.Errorf("the end without a signature %d, want %d", end, shortEnd(at))
	}
	// A signature in a refused batch: its end is at most the end of a lost signature.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{n.ops.Id}}))))
	e, _ := statemodel.Entitlement(ctx, n.db, dev)
	e.VoterId, e.TimeMs = n.nodeID(), n.stateTime()+timeToleranceMs
	e.ValidUntilMs = e.TimeMs + statemodel.SignedValidity(pki.DefaultOutageBudget).Milliseconds()
	bad := proto.Clone(e).(*raftv1.Entitlement)
	bad.Groups = append(bad.Groups, "admins")
	wantReject(t, n.apply(n.entitlements(n.f.node, e, bad)), "not the content of the state")
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
	if end, want := n.reductions(dev)["ops"], e.ValidUntilMs+e.GetMaxLifetimeMs()+clockToleranceMs+timeToleranceMs; end < want {
		t.Errorf("the end %d is before the last certificate of the refused signature %d", end, want)
	}

	// Off: SignedValidity is EntitlementLimit.
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetReplicaStaleness{MaxStalenessMs: -1}))))
	off := entitlementLimitMs + pki.OperationalLifetime(pki.DefaultOutageBudget).Milliseconds()
	at = again()
	long := n.reductions(dev)["ops"]
	if want := at + timeToleranceMs + off + clockToleranceMs + timeToleranceMs; long != want {
		t.Errorf("the end with the staleness off %d, want %d", long, want)
	}
	// On again: a later reduction keeps the larger end, and the lost signatures of the longer bound keep it for a
	// new reduction too.
	cut := n.stateTime()
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetReplicaStaleness{MaxStalenessMs: 0}))))
	again()
	lostEnd := cut + timeToleranceMs + off + clockToleranceMs + timeToleranceMs
	if end := n.reductions(dev)["ops"]; end < long || end < lostEnd {
		t.Errorf("the end after a shorter bound %d, want at least %d and %d (the lost signatures of the old bound)",
			end, long, lostEnd)
	}
	// The removal at the time of the state; after the lost end, the short end again.
	n.tick(n.reductions(dev)["ops"] + 1000)
	if got := n.reductions(dev); len(got) != 0 {
		t.Errorf("the reductions after their end: %v", got)
	}
	at = again()
	if end := n.reductions(dev)["ops"]; end != shortEnd(at) {
		t.Errorf("the end after the lost end %d, want %d", end, shortEnd(at))
	}
}

// TestIdentityOverwrittenSignature (plan 77 §4.2): a new signature of a voter replaces a signature on an older content;
// the old content is compared first.
func TestIdentityOverwrittenSignature(t *testing.T) {
	n := newIdentityNet(t)
	dev := n.bob.device
	old := n.signature(dev, n.now)
	mustApply(t, n.apply(n.entitlements(n.f.node, old)))
	old.ValidUntilMs = n.now + 5*24*3600_000 // the end is longer than each signature that the state does not have
	n.exec(`UPDATE entitlement_signatures SET valid_until_ms = ? WHERE subject_id = ?`, old.ValidUntilMs, dev)
	at := n.stateTime()
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: dev}))))
	want := old.ValidUntilMs + old.GetMaxLifetimeMs() + clockToleranceMs + timeToleranceMs
	if end := n.reductions(dev)["ops"]; end != max(want, shortEnd(at)) {
		t.Errorf("the end from the stored signature %d, want %d", end, max(want, shortEnd(at)))
	}
	n.exec(`DELETE FROM identity_reductions`) // the compare at the overwrite alone
	cur, _ := statemodel.Entitlement(ctx, n.db, dev)
	cur.VoterId, cur.TimeMs = n.nodeID(), n.now+1000
	cur.ValidUntilMs = cur.TimeMs + 3600_000
	mustApply(t, n.apply(n.entitlements(n.f.node, cur)))
	if end := n.reductions(dev)["ops"]; end < want {
		t.Errorf("the overwritten signature: the end %d, want at least %d", end, want)
	}
}

// TestIdentityInvalidGroup (plan 77 §4.2, F11): a group name that pki.CheckGroupName refuses in the state: a reduction
// of the whole subject with the longest end; the command is not rejected.
func TestIdentityInvalidGroup(t *testing.T) {
	n := newIdentityNet(t)
	prf := n.profile("kiosk", n.ops.Id)
	mustApply(t, n.apply(n.cs(ops(prf, n.token("kiosk token", "profile", prf.Id, "auto", 0)))))
	n.exec(`UPDATE groups SET name = 'Not A Label' WHERE id = ?`, n.ops.Id)
	at := n.stateTime()
	var dev string
	mustApply(t, n.apply(n.enroll("kiosk token", "kiosk-1", func(p *raftv1.EnrollDevice) { dev = p.DeviceId })))
	longest := at + timeToleranceMs + entitlementLimitMs + entitlementLimitMs + clockToleranceMs + timeToleranceMs
	if got := n.reductions(dev); got[""] < longest {
		t.Errorf("the reductions %v, want the whole device until at least %d", got, longest)
	}
}

// TestIdentityRestoreWarmUp (plan 77 §4.5, S-693): a restore and a RecoverCluster start a new warm-up from the time of the
// entry.
func TestIdentityRestoreWarmUp(t *testing.T) {
	life := pki.OperationalLifetime(pki.DefaultOutageBudget).Milliseconds()
	t.Run("RecoverCluster", func(t *testing.T) {
		n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
		n.enableAll()
		n1 := n.nodeID()
		n.tick(n.warmUpEnd() + 1000)
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecoverCluster{Manifest: n.nextManifest(
			func(m *signv1.Manifest) { RecoveryManifest(m, n1) }, n.f.root)}, n.f.node)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER,
			Payload: s.Body, Signer: n1, Signatures: s.Signatures})
		at := n.stateTime()
		mustApply(t, n.apply(data))
		if want := at + timeToleranceMs + entitlementLimitMs + life + clockToleranceMs + timeToleranceMs; n.warmUpEnd() < want {
			t.Errorf("the end of the warm-up after RecoverCluster %d, want at least %d", n.warmUpEnd(), want)
		}
	})
	restore := func(t *testing.T, unmanagedMs int64) {
		n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
		n.enableAll()
		if unmanagedMs > 0 {
			mustApply(t, n.apply(n.cs(ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: unmanagedMs}))))
		}
		n.tick(n.warmUpEnd() + 1000)
		sreq, req, key := n.newNodeRequestKey("n9")
		inv := &raftv1.CreateToken{Id: newID(t, "tok", time.Now()), Hash: tokenHash("the new owner invitation"), Kind: "user",
			UserId: n.owner.user, MaxUses: 1, ApprovalMode: "auto", ExpiresMs: n.now + time.Hour.Milliseconds()}
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecoverCluster{Manifest: n.nextManifest(restoreManifest(req),
			n.f.root), JoinRequest: sreq, OwnerInvitation: inv}, key)
		env := &raftv1.Envelope{Version: 2, Type: raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER, Payload: s.Body,
			Signer: req.GetNodeId(), Signatures: s.Signatures}
		n.seals++
		sealed := n.now + n.seals
		mustApply(t, n.apply(sealEnvelope(t, env, req.GetNodeId(), sealed, key)))
		want := sealed + timeToleranceMs + entitlementLimitMs + max(life, unmanagedMs) + clockToleranceMs + timeToleranceMs
		if n.warmUpEnd() != want {
			t.Errorf("the end of the warm-up after a restore %d, want %d", n.warmUpEnd(), want)
		}
	}
	t.Run("restore", func(t *testing.T) { restore(t, 0) })
	// S-693: an unmanaged device that an admin authorized after the backup has no row, and its certificate is valid for
	// up to the lifetime of the setting.
	t.Run("restore with unmanaged devices", func(t *testing.T) { restore(t, 90*24*3600_000) })
}

// TestIdentityGateStartUnmanaged (S-693): at the gate the state has each unmanaged device (it always has a row), so the
// warm-up does not get longer.
func TestIdentityGateStartUnmanaged(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(featureIdentityCert)
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * 24 * 3600_000}))))
	n.oldNodeReports()
	at := n.sealTime()
	if got := n.warmUpEnd(); got == 0 || got > longestEnd(at) {
		t.Errorf("the end of the warm-up %d, want at most %d", got, longestEnd(at))
	}
}

func hostIP4(t *testing.T, n *adminNet, h uint32) string {
	t.Helper()
	var c4, c6 string
	if err := n.db.QueryRow(`SELECT cidr4, cidr6 FROM networks`).Scan(&c4, &c6); err != nil {
		t.Fatal(err)
	}
	a4, _, err := statemodel.LeaseAddrs(c4, c6, h)
	if err != nil {
		t.Fatal(err)
	}
	return a4.String()
}
