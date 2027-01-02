package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// fleetDevices adds k active devices of the profile as direct rows (an enrollment of each one takes too long).
func fleetDevices(t *testing.T, c *certEnv, profile string, k int) []string {
	t.Helper()
	ctx := context.Background()
	nw, err := c.srv.network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := c.state.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := range k {
		h := uint32(1000 + i)
		a4, a6, err := statemodel.HostAddrs(nw.cidr4, nw.cidr6, h)
		if err != nil {
			t.Fatal(err)
		}
		pub, signing, keyID := make([]byte, 32), make([]byte, 32), make([]byte, 16)
		for _, b := range [][]byte{pub, signing, keyID} {
			_, _ = rand.Read(b)
		}
		id := fmt.Sprintf("dev_fleet%017d", i)
		if _, err := tx.Exec(`INSERT INTO devices (id, network_id, name, owner_profile_id, state, nebula_pubkey,
			signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms)
			VALUES (?, ?, ?, ?, 'active', ?, ?, ?, 0, ?, ?, ?, 1)`, id, nw.id, fmt.Sprintf("f%d", i), profile, pub,
			signing, keyID, h, a4.String(), a6.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO ip_allocations (network_id, host_number, device_id) VALUES (?, ?, ?)`, nw.id, h,
			id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	dropConfigCache(c.env)
	return out
}

// TestIdentityEpochOracle (plan 77 §4.4, §6, ADR-0104 item 5): a mass change of 3,000 devices (the profile fleet loses
// the group dev of the audience) brings the service over the limit; the step of the leader starts an epoch of dev; the
// keeper gets mg:epoch-1 in cert_groups; the configuration has the entry in place of the 3,000 rows and the service is
// active again. For each certificate (the old ones of the 3,000 devices, the old and the new one of the keeper), the
// identity of the mode certificate is a subset of the identity of the table of today. A mass reduction of whole
// devices after it gets no epoch: the service waits for the limit.
func TestIdentityEpochOracle(t *testing.T) {
	c := newCertEnv(t)
	ctx := context.Background()
	fleet := mustID(ids.Profile)
	put := func(groups ...string) {
		t.Helper()
		if res := c.changeSet(c.laptop, op(&raftv1.PutProfile{Id: fleet, Name: "fleet", OutageBudgetMs: 24 * 3600_000,
			BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto", GroupIds: groups})); res.Rejected() {
			t.Fatal(res.Reason)
		}
	}
	put()
	devices := fleetDevices(t, c, fleet, 3000)
	put(c.dev) // the state machine writes the shadow of each device of the profile
	if cfg := c.config(); !cfg.GetIdentity() || cfg.GetIdentityMode() != callertable.ModeCertificate {
		t.Fatalf("before the change: %v %q", cfg.GetIdentity(), cfg.GetIdentityMode())
	}
	entitlement := func(id string) *raftv1.Entitlement {
		t.Helper()
		e, err := statemodel.Entitlement(ctx, c.state, id)
		if err != nil || e == nil {
			t.Fatalf("the entitlement of %s: %v", id, err)
		}
		return e
	}
	old := map[string]*raftv1.Entitlement{"laptop": entitlement(c.laptop.id)}
	for _, id := range devices {
		old[id] = entitlement(id)
	}

	put() // the mass change: 3,000 reductions of dev
	if i := c.info(); i.GetIdentityState() != identityWaits || i.GetIdentityWaits() != waitsLimit {
		t.Fatalf("after the mass change: %v", i)
	}
	if err := c.srv.IdentityLimitStep(ctx, false); err != nil { // not the leader: nothing
		t.Fatal(err)
	}
	if n := countRows(t, c.env, "identity_epochs"); n != 0 {
		t.Fatalf("a node that is not the leader started %d epochs", n)
	}
	if err := c.srv.IdentityLimitStep(ctx, true); err != nil {
		t.Fatal(err)
	}
	var group string
	var epoch int64
	if err := c.state.QueryRow(`SELECT group_name, epoch FROM identity_epochs`).Scan(&group, &epoch); err != nil ||
		group != "dev" || epoch != 1 {
		t.Fatalf("the epoch: %q %d %v", group, epoch, err)
	}
	if text, err := telemetry.Text(c.reg); err != nil || !strings.Contains(text, `magrathea_identity_epochs_total{group="dev"} 1`) {
		t.Errorf("the metric of the epoch: %v\n%s", err, grepLines(text, "identity_epochs"))
	}
	dropConfigCache(c.env)
	snap, err := c.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if g := snap.bundles[c.laptop.id].GetCertGroups(); !slices.Contains(g, "mg:epoch-1") {
		t.Errorf("cert_groups of the keeper: %v", g)
	}
	cfg := c.config()
	if !cfg.GetIdentity() || cfg.GetIdentityMode() != callertable.ModeCertificate || len(cfg.GetCallers()) > 100 {
		t.Fatalf("after the epoch: %v %q, %d rows", cfg.GetIdentity(), cfg.GetIdentityMode(), len(cfg.GetCallers()))
	}
	if e := cfg.GetCertPath().GetEpochs(); len(e) != 1 || e[0].GetGroup() != "dev" || e[0].GetEpoch() != 1 {
		t.Errorf("the epoch entries: %v", e)
	}

	// The oracle: the table of today from the same state.
	nw, _ := c.srv.network(ctx)
	model, err := statemodel.Model(ctx, c.state, nw.id, nw.zone, c.srv.cfg.APIPort)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := statemodel.Policy(ctx, c.state, nw.id)
	pol, _ := policy.Parse(text)
	out, err := policy.Compile(pol, model)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := statemodel.LoadCallerKeys(ctx, c.state)
	oldT := callertable.TableOf("net", "gitlab", keys.ServiceCallers(model, out.Hosts[c.identity], c.identity, ""))
	newT := callertable.TableOf("net", "gitlab", cfg.GetCallers()).WithCert(cfg.GetIdentityMode(), cfg.GetCertPath())
	certs := map[string]*raftv1.Entitlement{"the new certificate of the keeper": entitlement(c.laptop.id)}
	for id, e := range old {
		certs["the old certificate of "+id] = e
	}
	for what, e := range certs {
		p, src := peerOf(t, e)
		for _, a := range src {
			n, o := newT.Lookup(a, p), oldT.Lookup(a, p)
			if n.Kind == serviceid.KindUnknown {
				continue
			}
			if n.Kind != o.Kind || n.Device != o.Device || n.Login != o.Login {
				t.Errorf("%s from %s: the mode certificate %+v, the table %+v", what, a, n, o)
				continue
			}
			for _, g := range n.Groups {
				if !slices.Contains(o.Groups, g) {
					t.Errorf("%s from %s: the group %s is not in the table %+v", what, a, g, o)
				}
			}
		}
	}
	// The keeper with its new certificate has the group; with its old certificate it does not.
	p, src := peerOf(t, certs["the new certificate of the keeper"])
	if id := newT.Lookup(src[0], p); !slices.Contains(id.Groups, "dev") {
		t.Errorf("the new certificate of the keeper: %+v", id)
	}
	p, src = peerOf(t, old["laptop"])
	if id := newT.Lookup(src[0], p); slices.Contains(id.Groups, "dev") {
		t.Errorf("the old certificate of the keeper (no epoch): %+v", id)
	}

	// A mass reduction of whole devices (for example the idle limit): no group for an epoch; the service waits.
	if _, err := c.state.Exec(`INSERT INTO identity_reductions SELECT id, '', 1, 1 << 60 FROM devices
		WHERE owner_profile_id = ?`, fleet); err != nil {
		t.Fatal(err)
	}
	dropConfigCache(c.env)
	if i := c.info(); i.GetIdentityState() != identityWaits || i.GetIdentityWaits() != waitsLimit {
		t.Errorf("a mass reduction of whole devices: %v", i)
	}
	if err := c.srv.IdentityLimitStep(ctx, true); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, c.env, "identity_epochs"); n != 1 {
		t.Errorf("a mass reduction of whole devices started an epoch: %d entries", n)
	}
}

// countRows is the number of the rows of a table of the state.
func countRows(t *testing.T, e *env, table string) int {
	t.Helper()
	var n int
	if err := e.state.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestIdentityEpochUnmanaged (plan 77 §4.4, question 653): the epoch of a group through the real command: the keeper
// gets it, an unmanaged device of the group does not, and the certificate of the unmanaged device is not blocked after
// the start (unmanagedBlocked compares with statemodel.Groups).
func TestIdentityEpochUnmanaged(t *testing.T) {
	c := newCertEnv(t)
	ctx := context.Background()
	id := mustID(ids.Device)
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	var user string
	if err := c.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, c.laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	day := int64(24 * 3600_000)
	if res := c.changeSet(c.laptop,
		&raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: &raftv1.SetUnmanagedClients{
			MaxLifetimeMs: 90 * day}}},
		&raftv1.Operation{Op: &raftv1.Operation_AddUnmanagedDevice{AddUnmanagedDevice: &raftv1.AddUnmanagedDevice{
			DeviceId: id, Name: "simon", OwnerUserId: user, NebulaPubkey: pub, LifetimeMs: 30 * day}}},
		&raftv1.Operation{Op: &raftv1.Operation_AuthorizeUnmanagedCertificate{
			AuthorizeUnmanagedCertificate: &raftv1.AuthorizeUnmanagedCertificate{DeviceId: id, LifetimeMs: 30 * day}}},
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{c.srv}).IssueUnmanagedCertificate(sctx,
		connect.NewRequest(&apiv1.IssueUnmanagedCertificateRequest{Device: "simon"}))
	if err != nil {
		t.Fatal(err)
	}
	if g := parseCert(t, resp.Msg.GetCertificate()).Groups(); !slices.Contains(g, "dev") {
		t.Fatalf("the unmanaged device is not in dev: %v", g)
	}
	// 500 reductions of dev (direct rows: the condition has its own tests in internal/fsm), and the command.
	for i := range 500 {
		if _, err := c.state.Exec(`INSERT INTO identity_reductions VALUES (?, 'dev', 1, 1 << 60)`,
			fmt.Sprintf("dev_fake%06d", i)); err != nil {
			t.Fatal(err)
		}
	}
	entry, err := nodeCommand(c.srv.signer, c.srv.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_START_IDENTITY_EPOCH,
		&raftv1.StartIdentityEpoch{Group: "dev", TimeMs: time.Now().UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := c.srv.raftApply(ctx, entry); err != nil || res.Rejected() {
		t.Fatalf("the epoch: %v %s", err, res.Reason)
	}
	for dev, want := range map[string]bool{c.laptop.id: true, id: false} {
		e, err := statemodel.Entitlement(ctx, c.state, dev)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(e.GetGroups(), "mg:epoch-1"); got != want {
			t.Errorf("%s: the epoch group %v, want %v (%v)", dev, got, want, e.GetGroups())
		}
	}
	list, err := c.srv.blocklist(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := parseCert(t, resp.Msg.GetCertificate()).Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(fp)
	for _, x := range list {
		if bytes.Equal(x, b) {
			t.Error("the certificate of the unmanaged device is blocked after the start of an epoch")
		}
	}
}
