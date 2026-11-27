package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/store"
	"google.golang.org/protobuf/proto"
)

var ctx = context.Background()

// fixture is a valid InitNetwork. The hooks change it at one layer before the next layer is signed.
type fixture struct {
	t        testing.TB
	now      time.Time
	node     sign.Signer
	root     sign.Signer // nil: no offline root
	caPEM    []byte
	manifest *signv1.Manifest
	payload  *raftv1.InitNetwork

	editManifest func(*signv1.Manifest)
	manifestBy   []sign.Signer // default: root, else node
	editPayload  func(*raftv1.InitNetwork)
	payloadBy    []sign.Signer // default: node
	purpose      sign.Purpose  // default: raft-command
	editEnvelope func(*raftv1.Envelope)
	fingerprint  []byte // FSM configuration; default: the fingerprint of the manifest
}

func newID(t testing.TB, prefix string, now time.Time) string {
	t.Helper()
	id, err := ids.New(prefix, now)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	now := time.Now()
	node, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA("n1", 365*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := ca.Cert.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	netID, nodeID, userID := newID(t, ids.Network, now), newID(t, ids.Node, now), newID(t, ids.User, now)
	tokenHash := sha256.Sum256([]byte("token value"))
	return &fixture{
		t: t, now: now, node: node, caPEM: caPEM,
		manifest: &signv1.Manifest{
			NetworkId: netID,
			CreatedMs: now.UnixMilli(),
			Nodes: []*signv1.ManifestNode{{
				Id: nodeID, Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: node.Public().Key,
				TlsSpkiHash: bytes.Repeat([]byte{7}, 32), CaCertificate: caPEM,
				Endpoints: []string{"192.0.2.1:4242"},
			}},
		},
		payload: &raftv1.InitNetwork{
			NetworkId: netID, Name: "home", Cidr4: "10.87.0.0/16", Cidr6: "fd12:3456:789a::/64",
			DnsZone: "home.internal", TimeMs: now.UnixMilli(),
			Owner: &raftv1.CreateUser{Id: userID, Login: "alice", DisplayName: "Alice", Roles: []string{"owner"}},
			OwnerInvitation: &raftv1.CreateToken{
				Id: newID(t, ids.Token, now), Hash: tokenHash[:], Kind: "user", UserId: userID, ApprovalMode: "auto",
				MaxUses: 1, ExpiresMs: now.Add(12 * time.Hour).UnixMilli(),
			},
		},
	}
}

func (f *fixture) withRoot() *fixture {
	root, _, err := sign.GenerateEd25519()
	if err != nil {
		f.t.Fatal(err)
	}
	f.root = root
	f.manifest.RootPubkey = root.Public().Key
	return f
}

// build signs the manifest, the payload and the envelope. It returns the entry and the network fingerprint.
func (f *fixture) build() ([]byte, []byte) {
	t := f.t
	t.Helper()
	m := proto.Clone(f.manifest).(*signv1.Manifest)
	if f.editManifest != nil {
		f.editManifest(m)
	}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	by := f.manifestBy
	if by == nil {
		if f.root != nil {
			by = []sign.Signer{f.root}
		} else {
			by = []sign.Signer{f.node}
		}
	}
	v1, err := sign.Sign(sign.PurposeManifest, body, by...)
	if err != nil {
		t.Fatal(err)
	}
	p := proto.Clone(f.payload).(*raftv1.InitNetwork)
	p.Manifest = v1
	if f.editPayload != nil {
		f.editPayload(p)
	}
	purpose := f.purpose
	if purpose == "" {
		purpose = sign.PurposeRaftCommand
	}
	pby := f.payloadBy
	if pby == nil {
		pby = []sign.Signer{f.node}
	}
	sp, err := sign.SignMessage(purpose, p, pby...)
	if err != nil {
		t.Fatal(err)
	}
	env := &raftv1.Envelope{
		Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_INIT_NETWORK, Payload: sp.GetBody(),
		Signer: f.manifest.GetNodes()[0].GetId(), Signatures: sp.GetSignatures(),
	}
	if f.editEnvelope != nil {
		f.editEnvelope(env)
	}
	data, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return data, manifest.Fingerprint(v1)
}

func newFSM(t testing.TB, fingerprint []byte) (*FSM, *sql.DB) {
	t.Helper()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"), store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f, err := New(db, Config{NetworkFingerprint: fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	return f, db
}

// run builds the fixture and applies it at index 1 to a new state machine.
func (f *fixture) run() (Result, *FSM, *sql.DB) {
	f.t.Helper()
	data, fp := f.build()
	if f.fingerprint != nil {
		fp = f.fingerprint
	}
	m, db := newFSM(f.t, fp)
	res, err := m.Apply(ctx, 1, 1, data)
	if err != nil {
		f.t.Fatalf("Apply: %v", err)
	}
	return res, m, db
}

func count(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// dump returns all rows of all tables as text, for comparisons of whole states.
func dump(t *testing.T, db *sql.DB) string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	var b strings.Builder
	for _, tb := range tables {
		order := " ORDER BY 1, 2"
		if c, err := db.Query(`SELECT * FROM ` + tb + ` LIMIT 0`); err == nil {
			if cols, _ := c.Columns(); len(cols) == 1 {
				order = " ORDER BY 1"
			}
			c.Close()
		}
		r, err := db.Query(`SELECT * FROM ` + tb + order)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%s %v\n", tb, vals)
		}
		r.Close()
	}
	return b.String()
}

func TestInitNetwork(t *testing.T) {
	f := newFixture(t)
	res, m, db := f.run()
	if res.Rejected() || res.Skipped {
		t.Fatalf("result %+v", res)
	}
	for table, want := range map[string]int{
		"networks": 1, "nodes": 1, "node_endpoints": 1, "node_cas": 1, "manifests": 1, "users": 1, "user_roles": 1,
		"tokens": 1, "policies": 1, "revisions": 1, "ip_allocations": 1, "network_auth_methods": 3,
		"command_rejections": 0, "devices": 0,
	} {
		if got := count(t, db, table); got != want {
			t.Errorf("%s: %d rows, want %d", table, got, want)
		}
	}
	var ip4, ip6, state string
	if err := db.QueryRow(`SELECT ip4, ip6 FROM nodes`).Scan(&ip4, &ip6); err != nil {
		t.Fatal(err)
	}
	if ip4 != "10.87.0.1" || ip6 != "fd12:3456:789a::1" {
		t.Errorf("node IPs %s %s", ip4, ip6)
	}
	if err := db.QueryRow(`SELECT state FROM users`).Scan(&state); err != nil || state != "invited" {
		t.Errorf("owner state %q, %v", state, err)
	}
	var hash []byte
	if err := db.QueryRow(`SELECT hash FROM revisions WHERE number = 0`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	env := &raftv1.Envelope{}
	data, _ := f.build()
	if err := proto.Unmarshal(data, env); err != nil {
		t.Fatal(err)
	}
	if want := RevisionHash(f.payload.GetNetworkId(), 0, nil, env.GetPayload()); !bytes.Equal(hash, want) {
		t.Error("revision 0 hash")
	}
	if idx, term, err := m.AppliedIndex(ctx); err != nil || idx != 1 || term != 1 {
		t.Errorf("applied %d/%d, %v", idx, term, err)
	}
	if _, err := db.Exec(`PRAGMA foreign_key_check`); err != nil {
		t.Error(err)
	}
}

func TestInitNetworkWithRoot(t *testing.T) {
	res, _, db := newFixture(t).withRoot().run()
	if res.Rejected() || count(t, db, "networks") != 1 {
		t.Fatalf("result %+v", res)
	}
}

// TestDeterministic applies the same entry on two nodes and compares the complete states.
func TestDeterministic(t *testing.T) {
	f := newFixture(t)
	data, fp := f.build()
	var dumps []string
	for range 2 {
		m, db := newFSM(t, fp)
		if res, err := m.Apply(ctx, 5, 2, data); err != nil || res.Rejected() {
			t.Fatalf("%+v %v", res, err)
		}
		dumps = append(dumps, dump(t, db))
	}
	if dumps[0] != dumps[1] {
		t.Errorf("states differ:\n%s\n---\n%s", dumps[0], dumps[1])
	}
}

func TestSkipAndSecondInit(t *testing.T) {
	f := newFixture(t)
	data, fp := f.build()
	m, db := newFSM(t, fp)
	if _, err := m.Apply(ctx, 3, 1, data); err != nil {
		t.Fatal(err)
	}
	before := dump(t, db)
	for _, idx := range []uint64{1, 3} {
		res, err := m.Apply(ctx, idx, 1, data)
		if err != nil || !res.Skipped {
			t.Errorf("index %d: %+v %v", idx, res, err)
		}
	}
	if dump(t, db) != before {
		t.Error("skipped entry changed the state")
	}
	res, err := m.Apply(ctx, 4, 1, data)
	if err != nil || !strings.Contains(res.Reason, "exists") {
		t.Errorf("second InitNetwork: %+v %v", res, err)
	}
}

func TestInitNetworkRejections(t *testing.T) {
	other, _, _ := sign.GenerateEd25519()
	env := func(edit func(*raftv1.Envelope)) func(*fixture) { return func(f *fixture) { f.editEnvelope = edit } }
	cases := map[string]func(f *fixture){
		"wrong fingerprint":      func(f *fixture) { f.fingerprint = bytes.Repeat([]byte{1}, 32) },
		"no signature":           env(func(e *raftv1.Envelope) { e.Signatures = nil }),
		"signed by another key":  func(f *fixture) { f.payloadBy = []sign.Signer{other} },
		"signed for another use": func(f *fixture) { f.purpose = sign.PurposeManifest },
		"payload changed":        env(func(e *raftv1.Envelope) { e.Payload = append(e.Payload, 0x50, 0) }),
		"signer is not the node": env(func(e *raftv1.Envelope) { e.Signer = "nod_x" }),
		"manifest by stranger":   func(f *fixture) { f.manifestBy = []sign.Signer{other} },
		"root missing":           func(f *fixture) { f.withRoot(); f.manifestBy = []sign.Signer{f.node} },
		"malformed payload":      env(func(e *raftv1.Envelope) { e.Payload = []byte{0xff} }),
		"other network ID":       func(f *fixture) { f.payload.NetworkId = newID(f.t, ids.Network, f.now) },
		"two nodes": func(f *fixture) {
			f.editManifest = func(m *signv1.Manifest) { m.Nodes = append(m.Nodes, nonvoter(f)) }
		},
		"no time":                func(f *fixture) { f.payload.TimeMs = 0 },
		"bad name":               func(f *fixture) { f.payload.Name = "Home" },
		"bad zone":               func(f *fixture) { f.payload.DnsZone = "home..internal" },
		"cidr4 too small":        func(f *fixture) { f.payload.Cidr4 = "10.87.0.0/25" },
		"cidr4 not masked":       func(f *fixture) { f.payload.Cidr4 = "10.87.1.0/16" },
		"cidr4 is IPv6":          func(f *fixture) { f.payload.Cidr4 = "fd00::/64" },
		"cidr6 not /64":          func(f *fixture) { f.payload.Cidr6 = "fd12:3456:789a::/48" },
		"owner without role":     func(f *fixture) { f.payload.Owner.Roles = []string{"admin"} },
		"unknown role":           func(f *fixture) { f.payload.Owner.Roles = []string{"owner", "root"} },
		"bad login":              func(f *fixture) { f.payload.Owner.Login = "-alice" },
		"bad user ID":            func(f *fixture) { f.payload.Owner.Id = "usr_1" },
		"token for another user": func(f *fixture) { f.payload.OwnerInvitation.UserId = newID(f.t, ids.User, f.now) },
		"token not single-use":   func(f *fixture) { f.payload.OwnerInvitation.MaxUses = 0 },
		"token expired":          func(f *fixture) { f.payload.OwnerInvitation.ExpiresMs = f.now.UnixMilli() },
		"unknown auth method":    func(f *fixture) { f.payload.AuthMethods = []string{"password", "oidc"} },
		"auth method twice":      func(f *fixture) { f.payload.AuthMethods = []string{"totp", "totp"} },
		"token hash short":       func(f *fixture) { f.payload.OwnerInvitation.Hash = []byte{1} },
		"token approval mode":    func(f *fixture) { f.payload.OwnerInvitation.ApprovalMode = "yes" },
		"CA expired at time":     func(f *fixture) { f.payload.TimeMs = f.now.Add(400 * 24 * time.Hour).UnixMilli() },
		"CA is not PEM":          func(f *fixture) { f.manifest.Nodes[0].CaCertificate = []byte("x") },
		"short TLS pin":          func(f *fixture) { f.manifest.Nodes[0].TlsSpkiHash = []byte{1} },
		"bad node ID":            func(f *fixture) { f.manifest.Nodes[0].Id = "n1" },
		"too many endpoints":     func(f *fixture) { f.manifest.Nodes[0].Endpoints = make([]string, 17) },
		"empty endpoint":         func(f *fixture) { f.manifest.Nodes[0].Endpoints = []string{""} },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			edit(f)
			res, m, db := f.run()
			if !res.Rejected() {
				t.Fatalf("not rejected")
			}
			t.Logf("reason: %s", res.Reason)
			if count(t, db, "networks") != 0 || count(t, db, "users") != 0 || count(t, db, "nodes") != 0 {
				t.Error("rejected command changed the state")
			}
			var reason string
			if err := db.QueryRow(`SELECT reason FROM command_rejections WHERE raft_index = 1`).Scan(&reason); err != nil ||
				reason != res.Reason {
				t.Errorf("rejection record %q, %v", reason, err)
			}
			if idx, _, _ := m.AppliedIndex(ctx); idx != 1 {
				t.Errorf("applied index %d", idx)
			}
		})
	}
}

func nonvoter(f *fixture) *signv1.ManifestNode {
	n := proto.Clone(f.manifest.Nodes[0]).(*signv1.ManifestNode)
	n.Id = newID(f.t, ids.Node, f.now)
	n.Role = signv1.ManifestNode_ROLE_NONVOTER
	n.ApiPubkey = bytes.Repeat([]byte{9}, 32)
	return n
}

// TestUnknownCommandStops: a node stops at an entry that it does not know (plans/08). The entry is not applied
// and not recorded, so the node applies it after an upgrade.
// TestUnknownCommandRejected: an unknown command version is not enabled by the feature gate (no node reported it),
// thus each node rejects it (features_test.go: a node stops when the feature is enabled).
func TestUnknownCommandRejected(t *testing.T) {
	cases := map[string]func(*raftv1.Envelope){
		"new version":          func(e *raftv1.Envelope) { e.Version = 2 },
		"version 0":            func(e *raftv1.Envelope) { e.Version = 0 },
		"new type":             func(e *raftv1.Envelope) { e.Type = 99 },
		"not implemented here": func(e *raftv1.Envelope) { e.Type = raftv1.CommandType_COMMAND_TYPE_PUBLISH_MANIFEST },
		"unspecified type":     func(e *raftv1.Envelope) { e.Type = 0 },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.editEnvelope = edit
			data, fp := f.build()
			m, db := newFSM(t, fp)
			before := dumpWithout(t, db, "command_rejections", "fsm_state")
			res, err := m.Apply(ctx, 1, 1, data)
			if err != nil || !strings.Contains(res.Reason, "needs a newer Magrathea on the nodes (no node)") {
				t.Fatalf("%+v %v", res, err)
			}
			if dumpWithout(t, db, "command_rejections", "fsm_state") != before {
				t.Error("state changed")
			}
		})
	}
}

func TestMalformedEnvelope(t *testing.T) {
	m, db := newFSM(t, bytes.Repeat([]byte{1}, 32))
	res, err := m.Apply(ctx, 1, 1, []byte{0xff, 0xff})
	if err != nil || res.Reason != "malformed envelope" {
		t.Fatalf("%+v %v", res, err)
	}
	if count(t, db, "command_rejections") != 1 {
		t.Error("no rejection record")
	}
}

// TestConstraintIsRejection: a constraint error of the schema is a deterministic rejection, not a stop.
func TestConstraintIsRejection(t *testing.T) {
	_, db := newFSM(t, bytes.Repeat([]byte{1}, 32))
	_, err := db.Exec(`INSERT INTO networks (id, name, cidr4, cidr6, dns_zone, cert_version, created_ms) VALUES ('net_x', 'a', '', '', '', 1, 0)`)
	if err == nil {
		t.Fatal("no constraint error")
	}
	if r := asRejection(fmt.Errorf("wrapped: %w", err)); r == nil || !strings.HasPrefix(r.reason, "constraint: ") {
		t.Errorf("asRejection = %v", r)
	}
	if asRejection(errors.New("disk I/O error")) != nil {
		t.Error("other errors must stop the node")
	}
}

func TestHostAddrs(t *testing.T) {
	p4, _ := parseCIDR4("10.87.0.0/24")
	p6, _ := parseCIDR6("fd00:1:2:3::/64")
	a4, a6, err := hostAddrs(p4, p6, 254)
	if err != nil || a4.String() != "10.87.0.254" || a6.String() != "fd00:1:2:3::fe" {
		t.Errorf("%v %v %v", a4, a6, err)
	}
	for _, n := range []uint32{0, 255, 1 << 20} {
		if _, _, err := hostAddrs(p4, p6, n); err == nil {
			t.Errorf("host number %d accepted", n)
		}
	}
}

func TestRevisionHashSeparation(t *testing.T) {
	a := RevisionHash("net_a", 1, bytes.Repeat([]byte{1}, 32), []byte("x"))
	for _, b := range [][]byte{
		RevisionHash("net_b", 1, bytes.Repeat([]byte{1}, 32), []byte("x")),
		RevisionHash("net_a", 2, bytes.Repeat([]byte{1}, 32), []byte("x")),
		RevisionHash("net_a", 1, bytes.Repeat([]byte{2}, 32), []byte("x")),
		RevisionHash("net_a", 1, bytes.Repeat([]byte{1}, 32), []byte("y")),
	} {
		if bytes.Equal(a, b) {
			t.Error("hash collision of different revisions")
		}
	}
}

// TestInitNetworkAuthMethods: a new network has the methods of the entry (release 0.12: with webauthn); an entry
// without them (an older release) gets password, totp and recovery, the same on each node.
func TestInitNetworkAuthMethods(t *testing.T) {
	for name, c := range map[string]struct {
		methods []string
		want    string
	}{
		"0.12":  {DefaultAuthMethods, "password,recovery,totp,webauthn"},
		"older": {nil, "password,recovery,totp"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.payload.AuthMethods = c.methods
			res, _, db := f.run()
			if res.Rejected() {
				t.Fatalf("result %+v", res)
			}
			var got string
			if err := db.QueryRow(`SELECT group_concat(method, ',') FROM (SELECT method FROM network_auth_methods ORDER BY method)`).Scan(&got); err != nil || got != c.want {
				t.Fatalf("methods %q (%v), want %q", got, err, c.want)
			}
		})
	}
}
