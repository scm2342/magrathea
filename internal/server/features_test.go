package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// TestDeviceFeatureRefusal (question 174): the configuration tells the agents about a device feature in the notice;
// after it is enabled, a device without it gets no certificate (FailedPrecondition, "update necessary"), and an
// agent with it renews. ListFeatures shows the device features and the node gate.
func TestDeviceFeatureRefusal(t *testing.T) {
	const f = "device/test"
	old := devfeature.Features
	devfeature.Features = []string{f}
	t.Cleanup(func() { devfeature.Features = old })
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var netID, user string
	if err := e.state.QueryRow(`SELECT id FROM networks`).Scan(&netID); err != nil {
		t.Fatal(err)
	}
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Hour).UnixMilli()
	if _, err := e.state.Exec(`INSERT INTO device_features (network_id, feature, phase, notice_ms, deadline_ms)
		VALUES (?, ?, 'notice', ?, ?)`, netID, f, time.Now().UnixMilli(), deadline); err != nil {
		t.Fatal(err)
	}
	// A new index: the node builds the configurations again.
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: mustID(ids.Group), Name: "eng"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	w, err := laptop.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if fs := w.Msg.GetConfig().GetDeviceFeatures(); len(fs) != 1 || fs[0].GetName() != f || fs[0].GetPhase() != "notice" ||
		fs[0].GetDeadlineMs() != deadline {
		t.Fatalf("device features of the configuration: %v", fs)
	}
	// In the notice: the old agent still renews.
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatalf("renewal in the notice: %v", err)
	}

	if _, err := e.state.Exec(`UPDATE device_features SET phase = 'enabled', enabled_ms = ?`, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	_, err = laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "update necessary") ||
		!strings.Contains(err.Error(), f) {
		t.Fatalf("renewal without the enabled feature: %v", err)
	}
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true,
		Features: []string{f}})); err != nil {
		t.Fatalf("renewal with the feature: %v", err)
	}
	if _, err := e.enrollClient().Enroll(ctx, connect.NewRequest(func() *apiv1.EnrollRequest {
		req, _, _ := e.enrollRequest(e.makeUserToken(laptop, user, "auto"), "phone", nil)
		return req
	}())); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "update necessary") {
		t.Fatalf("enrollment without the feature: %v", err)
	}

	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{e.srv}).ListFeatures(sctx, connect.NewRequest(&apiv1.ListFeaturesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	m := resp.Msg
	if len(m.GetDeviceFeatures()) != 1 || m.GetDeviceFeatures()[0].GetPhase() != "enabled" || m.GetQuotaPercent() != 90 ||
		m.GetGraceMs() != (240*time.Hour).Milliseconds() {
		t.Errorf("device features: %v", m)
	}
	var names []string
	for _, nf := range m.GetNodeFeatures() {
		if !nf.GetEnabled() {
			t.Errorf("node feature %s: lacking %v", nf.GetName(), nf.GetLackingNodes())
		}
		names = append(names, nf.GetName())
	}
	for _, want := range []string{f, "cmd/32/1", "op/50", "op/51", "op/52"} {
		if !slices.Contains(names, want) {
			t.Errorf("node features %v: no %s", names, want)
		}
	}
}

// TestLeaseRelease (question 175): a single-use token with an address in the IP pool lease of this node; the join
// descriptor names the node; the lease loop releases the address (it is not in the local queue), and the join
// descriptor no longer waits. The lease is at most 1/8 of the free addresses (here the configured 64).
func TestLeaseRelease(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if err := e.srv.KeepLease(ctx, 64); err != nil {
		t.Fatal(err)
	}
	var leased int
	if err := e.state.QueryRow(`SELECT count(*) FROM ip_leases WHERE host_number = 65534`).Scan(&leased); err != nil || leased != 1 {
		t.Fatalf("the highest address is not leased: %d, %v", leased, err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(laptop, op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "user", UserId: user,
		ApprovalMode: "auto", MaxUses: 1, ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value),
		Ip4: "10.87.255.254"})); res.Rejected() {
		t.Fatalf("a token address in the lease: %s", res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	desc := func() string {
		t.Helper()
		r, err := (&adminService{e.srv}).MakeJoinDescriptor(sctx, connect.NewRequest(&apiv1.MakeJoinDescriptorRequest{TokenHash: h[:]}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetWaitsForNode()
	}
	if w := desc(); w != "n1" {
		t.Fatalf("waits for %q, want n1", w)
	}
	if err := e.srv.KeepLease(ctx, 64); err != nil {
		t.Fatal(err)
	}
	if w := desc(); w != "" {
		t.Fatalf("after the lease loop: waits for %q", w)
	}
	if !strings.Contains(e.logBuf.String(), "leased addresses for tokens") {
		t.Error("no log line of the release")
	}
}

// rejectRelease is a Raft that rejects ReleaseLeaseHost.
type rejectRelease struct{ Raft }

func (r rejectRelease) Apply(ctx context.Context, entry []byte) (fsm.Result, error) {
	env := &raftv1.Envelope{}
	if proto.Unmarshal(entry, env) == nil && env.GetType() == raftv1.CommandType_COMMAND_TYPE_RELEASE_LEASE_HOST {
		return fsm.Result{Reason: "test: rejected"}, nil
	}
	return r.Raft.Apply(ctx, entry)
}

func leaseCount(t *testing.T, e *env) int {
	t.Helper()
	var n int
	if err := e.state.QueryRow(`SELECT count(*) FROM ip_leases WHERE node_id = ?`, e.srv.cfg.NodeID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestLeaseLoop (question 175, from a review): a rejected answer to the token addresses does not stop the top-up
// of the lease; a lease above the limit (for example 64 of release 0.15) gives the surplus back; the offline
// allocation skips only the addresses of valid tokens.
func TestLeaseLoop(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	owner := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.KeepLease(ctx, 64); err != nil {
		t.Fatal(err)
	}
	token := func(ip4 string) []byte {
		value, _ := NewToken(rand.Reader)
		h := sha256.Sum256([]byte(value))
		if res := e.changeSet(owner, op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "user", UserId: user,
			ApprovalMode: "auto", MaxUses: 1, ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value),
			Ip4: ip4})); res.Rejected() {
			t.Fatalf("token %s: %s", ip4, res.Reason)
		}
		return h[:]
	}

	// The answer is rejected: the top-up still runs.
	token("10.87.255.254")
	real := e.srv.cfg.Raft
	e.srv.cfg.Raft = rejectRelease{real}
	if _, err := e.state.Exec(`DELETE FROM ip_leases WHERE host_number < 65520`); err != nil { // 15 left: below the half
		t.Fatal(err)
	}
	_ = e.srv.KeepLease(ctx, 64)
	if n := leaseCount(t, e); n != 64 {
		t.Errorf("after a rejected answer: a lease of %d, want the top-up to 64", n)
	}
	e.srv.cfg.Raft = real

	// A smaller limit: the node gives the surplus back (not the address of the token: its answer releases it).
	if err := e.srv.KeepLease(ctx, 8); err != nil {
		t.Fatal(err)
	}
	if n := leaseCount(t, e); n != 8 {
		t.Errorf("after a smaller size: a lease of %d, want 8", n)
	}

	// An expired token does not hold an address of the lease for the offline allocation.
	var top uint32
	if err := e.state.QueryRow(`SELECT max(host_number) FROM ip_leases`).Scan(&top); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`INSERT INTO tokens (id, network_id, hash, kind, user_id, approval_mode, max_uses, uses,
		expires_ms, created_by, created_ms, host_number) SELECT ?, id, ?, 'user', ?, 'auto', 1, 0, 1, ?, 1, ? FROM networks`,
		mustID(ids.Token), bytes.Repeat([]byte{7}, 32), user, user, top); err != nil {
		t.Fatal(err)
	}
	prf := mustID(ids.Profile)
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(owner,
		op(&raftv1.PutProfile{Id: prf, Name: "fleet", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000,
			ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.srv.cfg.Raft = noQuorum{real}
	web := e.enroll(value, "web1")
	a4, _, _ := fsm.HostAddrs(ctx, e.state, e.net.NetworkID, top)
	if ip := parseCert(t, web.resp.GetCerts().GetOperationalCert()).Networks()[0].Addr(); ip != a4 {
		t.Errorf("offline address %s, want %s (the expired token holds nothing)", ip, a4)
	}
}
