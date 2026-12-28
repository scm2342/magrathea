package fsm

import (
	"fmt"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"google.golang.org/protobuf/proto"
)

const deviceLimitDay = int64(24 * 3600_000)

// limitTo sets the limit of a user ("" : the network default).
func (n *adminNet) limitTo(user string, max int64) {
	n.t.Helper()
	mustApply(n.t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetDeviceLimit{UserId: user, Max: max}), v2{stepUp: true})))
}

// userToken gives a token of a user with many uses.
func (n *adminNet) userToken(value, user, mode string) {
	n.t.Helper()
	mustApply(n.t, n.apply(n.changeSetV2(n.owner, ops(n.token(value, "user", user, mode, 0)), v2{stepUp: true})))
}

// TestDeviceLimitDefault (S-606, questions 617 and 621): the default is 20 devices for each user, also the pending ones;
// the device after the last permitted one is refused with the limit and the next step; a revoked device frees a place;
// a second state machine has the same state.
func TestDeviceLimitDefault(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob") // the first device
	n.userToken("many", bob.user, "approval")
	n.userToken("active", bob.user, "auto")
	var last string
	for i := 2; i <= 20; i++ {
		tok := "many"
		if i%2 == 0 {
			tok = "active"
		}
		mustApply(t, n.apply(n.enroll(tok, fmt.Sprintf("bob-%d", i), func(p *raftv1.EnrollDevice) { last = p.DeviceId })))
	}
	res := n.apply(n.enroll("many", "bob-21", nil))
	wantReject(t, res, "bob has 20 devices")
	for _, part := range []string{"the limit is 20", "Forget network", "ask an admin"} {
		if !strings.Contains(res.Reason, part) {
			t.Errorf("the reason %q has no %q", res.Reason, part)
		}
	}
	if got := n.count(`SELECT uses FROM tokens WHERE hash = ?`, tokenHash("many")); got != 9 {
		t.Errorf("the uses of the token after the refusal: %d", got)
	}
	n.addUserV2("carol") // the limit of one user is not the limit of another one
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetDeviceState{DeviceId: last, State: "revoked"}), v2{stepUp: true})))
	mustApply(t, n.apply(n.enroll("many", "bob-22", nil)))
	wantReject(t, n.apply(n.enroll("many", "bob-23", nil)), "the limit is 20")

	b, db := newFSM(t, n.m.cfg.NetworkFingerprint)
	for i, e := range n.log {
		if _, err := b.Apply(ctx, uint64(i+1), 1, e); err != nil {
			t.Fatal(err)
		}
	}
	if dump(t, n.db) != dump(t, db) {
		t.Error("the states of the two nodes differ")
	}
}

// TestDeviceLimitEachWay: the limit applies to each way to a new device of a user: a token, an IdP, an access request
// and an unmanaged device. A device of a profile has no limit here.
func TestDeviceLimitEachWay(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	refused := func(o ...any) []byte {
		return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	idp, user := newID(t, ids.Idp, n.f.now), newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}})))
	oidc := func(name string, first bool) []byte {
		return n.enrollOidc(n.oidcDevice("corp", name, func(o *raftv1.EnrollOidcDevice) {
			o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login = idp, "sub-dana", user, first, "dana"
		}))
	}
	mustApply(t, n.apply(oidc("dana-1", true)))
	mustApply(t, n.apply(change(&raftv1.SetRequestAccess{On: true}, &raftv1.SetUnmanagedClients{MaxLifetimeMs: 30 * deviceLimitDay})))
	n.userToken("dana", user, "auto")
	n.limitTo(user, 1)

	wantReject(t, n.apply(n.enroll("dana", "dana-2", nil)), "the limit is 1")
	wantReject(t, n.apply(oidc("dana-3", false)), "the limit is 1")
	wantReject(t, n.apply(refused(&raftv1.AddUnmanagedDevice{DeviceId: newID(t, ids.Device, n.f.now), Name: "dana-4",
		OwnerUserId: user, NebulaPubkey: randKey(t), LifetimeMs: deviceLimitDay})), "the limit is 1")
	body, _ := proto.Marshal(&apiv1.EnrollBody{Version: 1, DeviceName: "dana-5", NebulaPubkey: randKey(t), SigningPubkey: randKey(t)})
	request := newID(t, ids.Access, n.f.now)
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST,
		&raftv1.RecordAccessRequest{RequestId: request, EnrollBody: body, ClaimedName: "Dana", TimeMs: n.now})))
	approve := &raftv1.DecideAccessRequest{RequestId: request, Approve: true, DeviceId: newID(t, ids.Device, n.f.now),
		Mode: "auto", UserId: user}
	wantReject(t, n.apply(refused(approve)), "the limit is 1")

	n.limitTo("", 1)
	n.addProfileToken("kiosk", "auto", 0)
	for i := range 3 {
		mustApply(t, n.apply(n.enroll("kiosk", fmt.Sprintf("kiosk-%d", i), nil)))
	}
	n.limitTo(user, 2)
	mustApply(t, n.apply(change(approve)))
	wantReject(t, n.apply(oidc("dana-6", false)), "the limit is 2")
}

// TestDeviceLimitValues: the own value of a user wins over the default; 0 is no limit; the devices above a new lower
// limit stay; the values, the roles, the risk and the undo.
func TestDeviceLimitValues(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	n.userToken("many", bob.user, "auto")
	limit := func(user string, max int64) []byte {
		return n.changeSetV2(n.owner, ops(&raftv1.SetDeviceLimit{UserId: user, Max: max}),
			v2{stepUp: true, effects: make([]byte, 32)})
	}
	wantReject(t, n.apply(limit("", -1)), "SetDeviceLimit")
	wantReject(t, n.apply(limit("", 10001)), "10000")
	wantReject(t, n.apply(limit(bob.user, -2)), "SetDeviceLimit")
	wantReject(t, n.apply(limit("usr_none", 3)), "does not exist")
	wantReject(t, n.apply(n.changeSetV2(bob, ops(&raftv1.SetDeviceLimit{UserId: bob.user}),
		v2{stepUp: true, effects: make([]byte, 32)})), "role")

	add := func(i int) Result { return n.apply(n.enroll("many", fmt.Sprintf("bob-%d", i), nil)) }
	mustApply(t, add(2))
	mustApply(t, add(3))
	n.limitTo("", 2) // bob has 3: they stay
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetDeviceLimit().GetMax() != 20 || u[0].GetSetDeviceLimit().GetUserId() != "" {
		t.Errorf("the undo of the default: %v", u)
	}
	if got := n.count(`SELECT count(*) FROM devices WHERE owner_user_id = ? AND state = 'active'`, bob.user); got != 3 {
		t.Errorf("%d devices after the lower limit, want 3", got)
	}
	wantReject(t, add(4), "bob has 3 devices")
	n.limitTo(bob.user, 4)
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetDeviceLimit().GetMax() != -1 || u[0].GetSetDeviceLimit().GetUserId() != bob.user {
		t.Errorf("the undo of the own value: %v", u)
	}
	mustApply(t, add(4))
	wantReject(t, add(5), "the limit is 4")
	n.limitTo(bob.user, 0)
	mustApply(t, add(5))
	n.limitTo(bob.user, -1)
	wantReject(t, add(6), "the limit is 2")
	n.limitTo("", 0)
	mustApply(t, add(6))

	n.limitTo("", 20)
	for _, c := range []struct {
		user string
		max  int64
		risk Risk
	}{{"", 21, RiskHigh}, {"", 0, RiskHigh}, {"", 5, RiskLow}, {bob.user, 21, RiskHigh}, {bob.user, 0, RiskHigh},
		{bob.user, 5, RiskLow}, {bob.user, -1, RiskLow}} {
		rv := n.preview(ops(&raftv1.SetDeviceLimit{UserId: c.user, Max: c.max}))
		if rv.Risk != c.risk {
			t.Errorf("the risk of %d for %q: %v, want %v (%q)", c.max, c.user, rv.Risk, c.risk, rv.Warnings)
		}
	}
	if rv := n.preview(ops(&raftv1.SetDeviceLimit{Max: 5})); !strings.Contains(strings.Join(rv.Warnings, "\n"), "bob") {
		t.Errorf("the review does not name the user above the new limit: %q", rv.Warnings)
	}
}

// TestDeviceLimitGate: while a node of an older release is in the network, no node refuses a device.
func TestDeviceLimitGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(featureDeviceLimit)
	bob := n.addUser("bob")
	n.userToken("many", bob.user, "auto")
	for i := 2; i <= 22; i++ {
		mustApply(t, n.apply(n.enroll("many", fmt.Sprintf("bob-%d", i), nil)))
	}
}

// TestDeviceLimitDocument: the option maxDevicesPerUser of the network document sets the default; before the gate, the
// export does not write the key (a node of an older release refuses it) and a document with it is refused.
func TestDeviceLimitDocument(t *testing.T) {
	// plan is the document with only the option, and its operations.
	plan := func(n *adminNet) ([]byte, []*raftv1.Operation) {
		t.Helper()
		cur, err := ExportDocument(ctx, n.db, []string{netdoc.TypeOptions})
		if err != nil {
			t.Fatal(err)
		}
		options, max := *cur.Options, int64(7)
		options.MaxDevicesPerUser = &max
		doc := &netdoc.Document{Version: 1, Network: cur.Network, Options: &options}
		r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
		if err != nil {
			t.Fatal(err)
		}
		p, err := netdoc.Diff(cur, doc, r)
		if err != nil {
			t.Fatal(err)
		}
		out, err := netdoc.Write(doc)
		if err != nil {
			t.Fatal(err)
		}
		return out, p.Operations
	}
	n := documentState(t)
	if d, err := ExportDocument(ctx, n.db, nil); err != nil || d.Options.MaxDevicesPerUser == nil || *d.Options.MaxDevicesPerUser != 20 {
		t.Fatalf("the export: %v %v", d.Options, err)
	}
	doc, list := plan(n)
	data, id := n.docProposal(n.owner, list, doc, false, 3, nil)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	if got := n.count(`SELECT device_limit FROM networks`); got != 7 {
		t.Errorf("the default after the document: %d", got)
	}

	old := newAdminNet(t)
	old.oldNode(featureDeviceLimit)
	if d, err := ExportDocument(ctx, old.db, nil); err != nil || d.Options.MaxDevicesPerUser != nil {
		t.Fatalf("the export before the gate has the key: %v %v", d.Options, err)
	}
	doc, list = plan(old)
	data, _ = old.docProposal(old.owner, list, doc, true, 3, nil)
	wantReject(t, old.apply(data), "maxDevicesPerUser needs release 0.57")
}

// TestDeviceLimitHeldAddresses (S-609): a revoked device frees its place in the limit, but its address stays held until
// its certificate ends. A user can not hold the pool with "enroll, forget" in a loop.
func TestDeviceLimitHeldAddresses(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	n.userToken("many", bob.user, "approval")
	end := n.now + 90*deviceLimitDay
	i := 0
	tok := "many"
	cycle := func() Result {
		i++
		var id string
		res := n.apply(n.enroll(tok, fmt.Sprintf("loop-%d", i), func(p *raftv1.EnrollDevice) { id = p.DeviceId }))
		if res.Rejected() {
			return res
		}
		mustApply(t, n.apply(n.issued(n.f.node, &raftv1.IssuedCert{Fingerprint: randKey(t), DeviceId: id, NodeId: n.nodeID(),
			Kind: "bootstrap", Groups: []string{"mg:bootstrap"}, NotBeforeMs: n.now, NotAfterMs: end, KeyEpoch: 1})))
		mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}), v2{stepUp: true})))
		return res
	}
	for range maxHeldDevices {
		mustApply(t, cycle())
	}
	wantReject(t, cycle(), "bob has 40 revoked devices whose addresses are not free yet")

	n.limitTo(bob.user, 21) // two times the limit
	for range 2 {
		mustApply(t, cycle())
	}
	wantReject(t, cycle(), "the limit is 42")
	n.limitTo(bob.user, 0) // no limit
	mustApply(t, cycle())
	n.limitTo(bob.user, 5)
	wantReject(t, cycle(), "the limit is 40")

	n.now = end + 1 // the certificates ended
	tok = "later"
	n.userToken(tok, bob.user, "approval")
	end += 90 * deviceLimitDay
	mustApply(t, cycle())
}
