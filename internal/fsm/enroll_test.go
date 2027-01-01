package fsm

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// network is an initialized state machine with a counter for the log index.
type testNet struct {
	t     testing.TB
	f     *fixture
	m     *FSM
	db    *sql.DB
	index uint64
	now   int64
	log   [][]byte // all applied entries, in order
	seals int64    // the entries that seal added a seal to (a new time for each)
	// The parity hook of plan 77 (identity_parity_test.go): the snapshot after the last entry; off for benchmarks.
	idAfter        *identitySnap
	noIdentityHook bool
}

func newNet(t testing.TB) *testNet { t.Helper(); return newNetWith(t, nil) }

// newNetWith is newNet with a change of the fixture (for example, withRoot).
func newNetWith(t testing.TB, edit func(*fixture)) *testNet {
	t.Helper()
	f := newFixture(t)
	if edit != nil {
		edit(f)
	}
	data, fp := f.build()
	m, db := newFSM(t, fp)
	n := &testNet{t: t, f: f, m: m, db: db, now: f.now.UnixMilli()}
	if res := n.apply(data); res.Rejected() {
		t.Fatalf("InitNetwork: %s", res.Reason)
	}
	return n
}

// seal adds the seal of the node of the fixture (F08): the submitter, a new time and the signature. An entry that
// is not an envelope, or the first entry (InitNetwork), stays as it is.
func (n *testNet) seal(data []byte) []byte {
	env := &raftv1.Envelope{}
	if proto.Unmarshal(data, env) != nil || env.GetType() == raftv1.CommandType_COMMAND_TYPE_INIT_NETWORK ||
		env.GetSubmitter() != "" {
		return data
	}
	n.seals++
	return sealEnvelope(n.t, env, n.f.manifest.GetNodes()[0].GetId(), n.now+n.seals, n.f.node)
}

func sealEnvelope(t testing.TB, env *raftv1.Envelope, node string, ms int64, by sign.Signer) []byte {
	env = proto.Clone(env).(*raftv1.Envelope)
	env.Submitter, env.SubmittedMs, env.SubmitterSignatures = node, ms, nil
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.Sign(sign.PurposeRaftEnvelope, body, by)
	if err != nil {
		t.Fatal(err)
	}
	env.SubmitterSignatures = s.GetSignatures()
	out, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (n *testNet) apply(data []byte) Result {
	n.t.Helper()
	data = n.seal(data)
	n.index++
	n.log = append(n.log, data)
	before := n.identityHookBefore()
	res, err := n.m.Apply(ctx, n.index, 1, data)
	if err != nil {
		n.t.Fatalf("Apply: %v", err)
	}
	n.identityHookAfter(before, data, res)
	return res
}

func randKey(t testing.TB) []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func tokenHash(value string) []byte {
	h := sha256.Sum256([]byte(value))
	return h[:]
}

// enroll returns a valid EnrollDevice for the token value, with the next free address. edit changes it before the
// node signs it.
func (n *testNet) enroll(token, name string, edit func(*raftv1.EnrollDevice), by ...sign.Signer) []byte {
	t := n.t
	t.Helper()
	_, ip4, ip6, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now)
	if err != nil {
		t.Fatal(err)
	}
	p := &raftv1.EnrollDevice{
		DeviceId: newID(t, ids.Device, n.f.now), TokenHash: tokenHash(token), Name: name,
		NebulaPubkey: randKey(t), SigningPubkey: randKey(t), Ip4: ip4.String(), Ip6: ip6.String(), TimeMs: n.now,
	}
	if edit != nil {
		edit(p)
	}
	// A token with a proof key (F21): the proof of the value, unless the test set EnrollBody (empty: no proof).
	var key []byte
	_ = n.db.QueryRow(`SELECT proof_pubkey FROM tokens WHERE hash = ?`, p.GetTokenHash()).Scan(&key)
	if len(key) > 0 && p.EnrollBody == nil {
		proofOf(t, token, nil)(p)
	}
	if by == nil {
		by = []sign.Signer{n.f.node}
	}
	sp, err := sign.SignMessage(sign.PurposeRaftCommand, p, by...)
	if err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_ENROLL_DEVICE,
		Payload: sp.GetBody(), Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: sp.GetSignatures()})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// addProfileToken adds a profile and a token for it directly in the database (ApplyChangeSet comes in step 4d).
func (n *testNet) addProfileToken(value, mode string, maxUses int) string {
	n.t.Helper()
	netID := n.f.payload.GetNetworkId()
	prf := newID(n.t, ids.Profile, n.f.now)
	if _, err := n.db.Exec(`INSERT INTO profiles (id, network_id, name, outage_budget_ms, bootstrap_lifetime_ms, approval_mode, lighthouse, relay, gateway, key_rotation_ms, max_replica_staleness_ms, strict_outbound, enroll_without_quorum, created_ms, deleted_ms) VALUES (?, ?, ?, 1, 1, 'auto', 0, 0, 0, 0, 0, 0, 0, 1, NULL)`,
		prf, netID, "p"+strings.ToLower(prf[len(prf)-6:])); err != nil {
		n.t.Fatal(err)
	}
	if _, err := n.db.Exec(`INSERT INTO tokens (id, network_id, hash, kind, user_id, profile_id, approval_mode, max_uses, uses, expires_ms, created_by, created_ms, revoked_ms, proof_pubkey) VALUES (?, ?, ?, 'profile', NULL, ?, ?, ?, 0, ?, 'test', 1, NULL, NULL)`,
		newID(n.t, ids.Token, n.f.now), netID, tokenHash(value), prf, mode, maxUses, n.now+3600_000); err != nil {
		n.t.Fatal(err)
	}
	return prf
}

func (n *testNet) device(name string) (state, ip4, ip6 string, host int) {
	n.t.Helper()
	err := n.db.QueryRow(`SELECT state, ip4, ip6, host_number FROM devices WHERE name = ? AND state <> 'revoked'`, name).
		Scan(&state, &ip4, &ip6, &host)
	if err != nil {
		n.t.Fatalf("device %s: %v", name, err)
	}
	return
}

func (n *testNet) uses(hash []byte) int {
	var u int
	if err := n.db.QueryRow(`SELECT uses FROM tokens WHERE hash = ?`, hash).Scan(&u); err != nil {
		n.t.Fatal(err)
	}
	return u
}

func mustApply(t testing.TB, res Result) {
	t.Helper()
	if res.Rejected() {
		t.Fatalf("rejected: %s", res.Reason)
	}
}

func wantReject(t *testing.T, res Result, part string) {
	t.Helper()
	if res.Reason == "" || !strings.Contains(res.Reason, part) { // an applied change is never a rejection
		t.Errorf("reason %q, want %q", res.Reason, part)
	}
}

func TestEnrollOwnerDevice(t *testing.T) {
	n := newNet(t)
	mustApply(t, n.apply(n.enroll("token value", "laptop", nil)))
	state, ip4, ip6, host := n.device("laptop")
	if state != "active" || ip4 != "10.87.0.16" || ip6 != "fd12:3456:789a::10" || host != 16 {
		t.Errorf("device %s %s %s %d", state, ip4, ip6, host)
	}
	var owner string
	if err := n.db.QueryRow(`SELECT owner_user_id FROM devices`).Scan(&owner); err != nil ||
		owner != n.f.payload.GetOwner().GetId() {
		t.Errorf("owner %q, %v", owner, err)
	}
	if u := n.uses(tokenHash("token value")); u != 1 {
		t.Errorf("uses %d", u)
	}
	// The owner invitation is single-use.
	wantReject(t, n.apply(n.enroll("token value", "phone", nil)), "no uses left")
}

func TestEnrollApprovalModes(t *testing.T) {
	n := newNet(t)
	n.addProfileToken("holding", "holding", 0)
	n.addProfileToken("approval", "approval", 2)
	n.addProfileToken("restricted", "auto-restricted", 0)
	mustApply(t, n.apply(n.enroll("holding", "build-1", nil)))
	mustApply(t, n.apply(n.enroll("holding", "build-2", nil)))
	mustApply(t, n.apply(n.enroll("approval", "kiosk-1", nil)))
	for name, want := range map[string]string{"build-1": "quarantined", "build-2": "quarantined", "kiosk-1": "pending"} {
		if s, _, _, _ := n.device(name); s != want {
			t.Errorf("%s: state %s, want %s", name, s, want)
		}
	}
	if _, _, _, h := n.device("build-2"); h != 17 {
		t.Errorf("build-2 host %d", h)
	}
	if u := n.uses(tokenHash("holding")); u != 2 {
		t.Errorf("uses of the multi-use token: %d", u)
	}
	wantReject(t, n.apply(n.enroll("restricted", "r-1", nil)), "release 0.17") // the gate
}

func TestEnrollRejections(t *testing.T) {
	other, _, _ := sign.GenerateEd25519()
	cases := map[string]struct {
		setup func(n *testNet)
		token string
		edit  func(*raftv1.EnrollDevice)
		by    []sign.Signer
		want  string
	}{
		"unknown token":  {token: "nothing", want: "unknown token"},
		"expired token":  {setup: func(n *testNet) { n.exec(`UPDATE tokens SET expires_ms = ?`, n.now) }, want: "expired"},
		"revoked token":  {setup: func(n *testNet) { n.exec(`UPDATE tokens SET revoked_ms = 1`) }, want: "revoked"},
		"disabled user":  {setup: func(n *testNet) { n.exec(`UPDATE users SET state = 'disabled'`) }, want: "disabled"},
		"bad name":       {edit: func(p *raftv1.EnrollDevice) { p.Name = "My Laptop" }, want: "DNS label"},
		"bad device ID":  {edit: func(p *raftv1.EnrollDevice) { p.DeviceId = "dev_1" }, want: "device ID"},
		"short key":      {edit: func(p *raftv1.EnrollDevice) { p.NebulaPubkey = p.NebulaPubkey[:31] }, want: "nebula_pubkey"},
		"no time":        {edit: func(p *raftv1.EnrollDevice) { p.TimeMs = 0 }, want: "time_ms"},
		"node address":   {edit: func(p *raftv1.EnrollDevice) { p.Ip4, p.Ip6 = "10.87.0.5", "fd12:3456:789a::5" }, want: "for nodes"},
		"other ip6":      {edit: func(p *raftv1.EnrollDevice) { p.Ip6 = "fd12:3456:789a::11" }, want: "host number of ip4"},
		"outside":        {edit: func(p *raftv1.EnrollDevice) { p.Ip4 = "10.88.0.16" }, want: "outside"},
		"broadcast":      {edit: func(p *raftv1.EnrollDevice) { p.Ip4, p.Ip6 = "10.87.255.255", "fd12:3456:789a::ffff" }, want: "outside"},
		"no IP":          {edit: func(p *raftv1.EnrollDevice) { p.Ip4 = "" }, want: "invalid"},
		"other node key": {by: []sign.Signer{other}, want: "signature"},
		"node removed":   {setup: func(n *testNet) { n.exec(`UPDATE nodes SET state = 'removed'`) }, want: "not an active node"},
		"address in use": {setup: func(n *testNet) { n.occupy(16, 0) }, want: "in use"},
		"early reuse":    {setup: func(n *testNet) { n.occupy(16, n.now+1) }, want: "no early reuse"},
		"deleted profile": {setup: func(n *testNet) {
			n.addProfileToken("pt", "auto", 0)
			n.exec(`UPDATE profiles SET deleted_ms = 1`)
		}, token: "pt", want: "deleted"},
		"name in use": {setup: func(n *testNet) { n.enrollOther("laptop") }, want: "name"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			n := newNet(t)
			if c.setup != nil {
				c.setup(n)
			}
			token := c.token
			if token == "" {
				token = "token value"
			}
			before := dumpWithout(t, n.db, "command_rejections", "fsm_state")
			data := n.enroll(token, "laptop", func(p *raftv1.EnrollDevice) {
				if name == "address in use" || name == "early reuse" {
					p.Ip4, p.Ip6 = "10.87.0.16", "fd12:3456:789a::10"
				}
				if c.edit != nil {
					c.edit(p)
				}
			}, c.by...)
			res := n.apply(data)
			wantReject(t, res, c.want)
			if after := dumpWithout(t, n.db, "command_rejections", "fsm_state"); after != before {
				t.Error("rejected enrollment changed the state (token use, device or address)")
			}
		})
	}
}

func (n *testNet) exec(q string, args ...any) {
	n.t.Helper()
	if _, err := n.db.Exec(q, args...); err != nil {
		n.t.Fatal(err)
	}
}

// occupy puts a device of another token on host 16. reuseAfter > 0 releases it with that reuse time.
func (n *testNet) occupy(host int, reuseAfter int64) {
	n.t.Helper()
	n.addProfileToken("other", "auto", 0)
	mustApply(n.t, n.apply(n.enroll("other", "other", nil)))
	if reuseAfter > 0 {
		n.exec(`UPDATE devices SET state = 'revoked' WHERE name = 'other'`)
		n.exec(`UPDATE ip_allocations SET device_id = NULL, reuse_after_ms = ? WHERE host_number = ?`, reuseAfter, host)
	}
}

func (n *testNet) enrollOther(name string) {
	n.t.Helper()
	n.addProfileToken("other", "auto", 0)
	mustApply(n.t, n.apply(n.enroll("other", name, nil)))
}

// dumpWithout is dump without the bookkeeping tables of Apply.
func dumpWithout(t *testing.T, db *sql.DB, tables ...string) string {
	// A direct write of a test (not an entry) fires the triggers of migration 94; Apply empties identity_dirty.
	tables = append(tables, "identity_dirty")
	var keep []string
	for _, line := range strings.Split(dump(t, db), "\n") {
		skip := false
		for _, tb := range tables {
			if strings.HasPrefix(line, tb+" ") {
				skip = true
			}
		}
		if !skip {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

func TestEnrollBeforeInit(t *testing.T) {
	f := newFixture(t)
	_, fp := f.build()
	m, db := newFSM(t, fp)
	n := &testNet{t: t, f: f, m: m, db: db, now: f.now.UnixMilli()}
	n.exec(`INSERT INTO networks (id, name, cidr4, cidr6, dns_zone, cert_version, created_ms) VALUES (?, 'x', '10.87.0.0/16', 'fd12:3456:789a::/64', 'x.internal', 2, 1)`,
		f.payload.GetNetworkId())
	data := n.enroll("token value", "laptop", nil)
	n.exec(`DELETE FROM networks`)
	// The seal of the entry fails first: no node is in the state before InitNetwork.
	wantReject(t, n.apply(data), "is not an active node")
}

func TestReuseAfterExpiry(t *testing.T) {
	n := newNet(t)
	n.occupy(16, n.now+1000)
	n.addProfileToken("p", "auto", 0)
	// Before the reuse time, the leader skips host 16.
	if h, _, _, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now); err != nil || h != 17 {
		t.Fatalf("next host %d, %v", h, err)
	}
	n.now += 1000
	if h, _, _, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now); err != nil || h != 16 {
		t.Fatalf("next host after the reuse time %d, %v", h, err)
	}
	mustApply(t, n.apply(n.enroll("p", "new", nil)))
	if _, ip4, _, _ := n.device("new"); ip4 != "10.87.0.16" {
		t.Errorf("reused address %s", ip4)
	}
}

func TestCanonicalAddresses(t *testing.T) {
	n := newNet(t)
	mustApply(t, n.apply(n.enroll("token value", "laptop", func(p *raftv1.EnrollDevice) {
		p.Ip6 = "FD12:3456:789A:0:0:0:0:10"
	})))
	if _, _, ip6, _ := n.device("laptop"); ip6 != "fd12:3456:789a::10" {
		t.Errorf("stored ip6 %q", ip6)
	}
}

func TestNextDeviceAddrs(t *testing.T) {
	n := newNet(t)
	netID := n.f.payload.GetNetworkId()
	n.exec(`UPDATE networks SET cidr4 = '10.87.0.0/24'`)
	n.addProfileToken("p", "auto", 0)
	// Hosts 16 and 18 used: the gap 17 comes first.
	for _, name := range []string{"a", "b", "c"} {
		mustApply(t, n.apply(n.enroll("p", name, nil)))
	}
	n.exec(`UPDATE devices SET state = 'revoked' WHERE name = 'b'`)
	n.exec(`UPDATE ip_allocations SET device_id = NULL, reuse_after_ms = 0 WHERE host_number = 17`)
	if h, _, _, err := NextDeviceAddrs(ctx, n.db, netID, n.now); err != nil || h != 17 {
		t.Errorf("next %d, %v", h, err)
	}
	// Fill the /24 (hosts 16–254; 255 is the broadcast address).
	for h := 19; h <= 254; h++ {
		n.exec(`INSERT INTO ip_allocations VALUES (?, ?, NULL, NULL, ?)`, netID, h, n.now+1)
	}
	n.exec(`UPDATE ip_allocations SET reuse_after_ms = ? WHERE host_number = 17`, n.now+1)
	if _, _, _, err := NextDeviceAddrs(ctx, n.db, netID, n.now); !errors.Is(err, ErrPoolFull) {
		t.Errorf("full pool: %v", err)
	}
}

// TestEnrollDeterministic applies the same log on two nodes.
func TestEnrollDeterministic(t *testing.T) {
	a := newNet(t)
	a.apply(a.enroll("token value", "laptop", nil))
	a.apply(a.enroll("token value", "phone", nil)) // rejected: used
	a.apply(a.enroll("nothing", "x", nil))

	// The same log (with the seals) on a second node.
	b, db := newFSM(t, a.m.cfg.NetworkFingerprint)
	for i, e := range a.log {
		if _, err := b.Apply(ctx, uint64(i+1), 1, e); err != nil {
			t.Fatal(err)
		}
	}
	if dump(t, a.db) != dump(t, db) {
		t.Error("states differ")
	}
}
