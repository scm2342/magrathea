package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// certEnv is serviceEnv with the option identity, the capability device/service-identity-cert of the host and the
// end of the warm-up in the past: the host gets the mode certificate. More devices of the profile web are callers
// (the profile has the group dev); value is the token of the profile.
type certEnv struct {
	*env
	laptop, web   *agent
	svc, identity string
	dev, share    string // the group IDs
	prf, value    string // the profile web and the value of its token
}

func newCertEnv(t *testing.T) *certEnv {
	t.Helper()
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	c := &certEnv{env: e}
	c.laptop = e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, c.laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	c.prf, c.dev, c.share = mustID(ids.Profile), mustID(ids.Group), mustID(ids.Group)
	c.value, _ = NewToken(rand.Reader)
	h := sha256.Sum256([]byte(c.value))
	if res := e.changeSet(c.laptop,
		op(&raftv1.CreateGroup{Id: c.dev, Name: "dev"}), op(&raftv1.CreateGroup{Id: c.share, Name: "share-git"}),
		op(&raftv1.SetGroupMembers{GroupId: c.dev, UserIds: []string{user}}),
		op(&raftv1.PutProfile{Id: c.prf, Name: "web", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000,
			ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: c.prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(c.value)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c.web = e.enroll(c.value, "web1")
	if _, err := e.state.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) SELECT ?, network_id, id, 1, 0, x'', '' FROM nodes LIMIT 1`, c.web.id); err != nil {
		t.Fatal(err)
	}
	setHostFeatures(t, e, c.web.id, devfeature.ServiceProxy, devfeature.ServiceIdentity, devfeature.ServiceIdentityCert)
	c.svc = mustID(ids.DeviceService)
	if res := e.changeSet(c.laptop, op(&raftv1.SetDeviceServices{Mode: fsm.ServicesProfiles}),
		op(&raftv1.PutService{Id: c.svc, Name: "gitlab", HostIds: []string{c.web.id}, Ports: []uint32{443},
			Groups: []string{c.share}, Identity: true}),
		op(&raftv1.SetPolicy{Text: "allow from group:dev to group:share-git tcp/443\nallow from any to any icmp\n"}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if err := e.state.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, c.svc).Scan(&c.identity); err != nil {
		t.Fatal(err)
	}
	c.warmUpEnd(1)
	return c
}

// warmUpEnd sets the end of the warm-up (a test: the state machine sets it at the gate).
func (c *certEnv) warmUpEnd(ms int64) {
	c.t.Helper()
	if _, err := c.state.Exec(`UPDATE networks SET identity_cert_from_ms = ?`, ms); err != nil {
		c.t.Fatal(err)
	}
	dropConfigCache(c.env)
}

// config is the service configuration of the host web1.
func (c *certEnv) config() *apiv1.ServiceConfig {
	c.t.Helper()
	dropConfigCache(c.env)
	return snapService(c.t, c.env, c.web.id)
}

// info is the identity of the service in the admin list.
func (c *certEnv) info() *apiv1.ServiceIdentityInfo {
	c.t.Helper()
	var user string
	if err := c.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, c.laptop.id).Scan(&user); err != nil {
		c.t.Fatal(err)
	}
	sctx := context.WithValue(context.Background(), sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	r, err := (&adminService{c.srv}).ListDeviceServices(sctx, connect.NewRequest(&apiv1.ListDeviceServicesRequest{}))
	if err != nil {
		c.t.Fatal(err)
	}
	return r.Msg.GetServices()[0].GetIdentities()[0]
}

// peerOf is the certificate of the tunnel that an entitlement gives (the current one, or an old one that a node with
// an old replica still signs), and the source addresses of its networks.
func peerOf(t *testing.T, e *raftv1.Entitlement) (*callertable.PeerCert, []netip.Addr) {
	t.Helper()
	p := &callertable.PeerCert{Name: e.GetName(), Key: e.GetNebulaPubkey(), Groups: e.GetGroups()}
	var src []netip.Addr
	for _, n := range e.GetNetworks() {
		pr := netip.MustParsePrefix(n)
		p.Networks = append(p.Networks, pr)
		src = append(src, pr.Addr())
	}
	for _, n := range e.GetUnsafeNetworks() {
		p.UnsafeNetworks = append(p.UnsafeNetworks, netip.MustParsePrefix(n))
	}
	return p, src
}

// TestServiceIdentityCertMode (plan 77 §4.3, ADR-0104 items 1, 6, 7): a host with the capability gets the mode
// certificate after the warm-up: the rows only for the server nodes and the reduced callers, and the path of the
// certificate; the caller without a row gets its identity from its certificate. During the warm-up, on a host
// without the capability and for a strict service the host gets the table, and the state says the mode, the reason
// and the end of the warm-up.
func TestServiceIdentityCertMode(t *testing.T) {
	c := newCertEnv(t)
	ctx := context.Background()
	lookup := func(cfg *apiv1.ServiceConfig, id string) *serviceid.Identity {
		t.Helper()
		e, err := statemodel.Entitlement(ctx, c.state, id)
		if err != nil || e == nil {
			t.Fatalf("the entitlement of %s: %v", id, err)
		}
		p, src := peerOf(t, e)
		return callertable.TableOf("net", "gitlab", cfg.GetCallers()).WithCert(cfg.GetIdentityMode(),
			cfg.GetCertPath()).Lookup(src[0], p)
	}
	cfg := c.config()
	if cfg.GetIdentityMode() != callertable.ModeCertificate || !cfg.GetIdentity() {
		t.Fatalf("the mode: %q (identity %v)", cfg.GetIdentityMode(), cfg.GetIdentity())
	}
	for _, r := range cfg.GetCallers() {
		if r.GetKind() != "node" && r.GetCertName() != "" {
			t.Errorf("a row of a caller without a reduction: %v", r)
		}
	}
	p := cfg.GetCertPath()
	if p.GetZone() != "home.internal" || strings.Join(p.GetAudience(), ",") != "dev" ||
		strings.Join(p.GetAdmitGroups(), ",") != "dev" || p.GetAdmitAny() {
		t.Errorf("the path of the certificate: %v", p)
	}
	if id := lookup(cfg, c.laptop.id); id.Kind != serviceid.KindDevice || id.Device != "laptop" || id.Login != "alice" ||
		strings.Join(id.Groups, ",") != "dev" {
		t.Errorf("the laptop from its certificate: %+v", id)
	}
	if i := c.info(); i.GetIdentityMode() != statemodel.IdentityModeCertificate || i.GetIdentityModeReason() != "" ||
		i.GetIdentityCertFromMs() != 1 || i.GetIdentityState() != identityActive {
		t.Errorf("the state of the service: %v", i)
	}

	// A reduction through the real path: the user of the laptop leaves the group dev. Its old certificate (the
	// entitlement before the change) meets its row: no group.
	old, _ := statemodel.Entitlement(ctx, c.state, c.laptop.id)
	var user string
	if err := c.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, c.laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if res := c.changeSet(c.laptop, op(&raftv1.SetGroupMembers{GroupId: c.dev})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	cfg = c.config()
	p0, src := peerOf(t, old)
	if id := callertable.TableOf("net", "gitlab", cfg.GetCallers()).WithCert(cfg.GetIdentityMode(),
		cfg.GetCertPath()).Lookup(src[0], p0); id.Kind != serviceid.KindUnknown && len(id.Groups) != 0 {
		t.Errorf("the old certificate after the removal of the group: %+v", id)
	}
	if !slices.ContainsFunc(cfg.GetCallers(), func(r *apiv1.ServiceCaller) bool { return r.GetIp4() == src[0].String() }) {
		t.Errorf("no row for the reduced laptop: %v", cfg.GetCallers())
	}
	if res := c.changeSet(c.laptop, op(&raftv1.SetGroupMembers{GroupId: c.dev, UserIds: []string{user}})); res.Rejected() {
		t.Fatal(res.Reason)
	}

	// The warm-up: the table, with the reason and the end.
	end := time.Now().Add(31 * 24 * time.Hour).UnixMilli()
	c.warmUpEnd(end)
	if cfg = c.config(); cfg.GetIdentityMode() != callertable.ModeTable || cfg.GetCertPath() != nil ||
		!slices.ContainsFunc(cfg.GetCallers(), func(r *apiv1.ServiceCaller) bool { return r.GetName() == "laptop" }) {
		t.Errorf("the warm-up: %q %v", cfg.GetIdentityMode(), cfg.GetCallers())
	}
	if i := c.info(); i.GetIdentityMode() != statemodel.IdentityModeTable ||
		i.GetIdentityModeReason() != statemodel.ModeReasonWarmUp || i.GetIdentityCertFromMs() != end {
		t.Errorf("the state in the warm-up: %v", i)
	}
	c.warmUpEnd(1)

	// A host without the capability: the table.
	setHostFeatures(t, c.env, c.web.id, devfeature.ServiceProxy, devfeature.ServiceIdentity)
	if cfg = c.config(); cfg.GetIdentityMode() != callertable.ModeTable || cfg.GetCertPath() != nil {
		t.Errorf("a host without the capability: %q", cfg.GetIdentityMode())
	}
	if i := c.info(); i.GetIdentityModeReason() != statemodel.ModeReasonCapability {
		t.Errorf("the reason without the capability: %v", i)
	}
	setHostFeatures(t, c.env, c.web.id, devfeature.ServiceProxy, devfeature.ServiceIdentity, devfeature.ServiceIdentityCert)

	// identity: strict: the table on a host with the capability.
	if res := c.changeSet(c.laptop, op(&raftv1.PutService{Id: c.svc, Name: "gitlab", HostIds: []string{c.web.id},
		Ports: []uint32{443}, Groups: []string{c.share}, Identity: true, IdentityStrict: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if cfg = c.config(); cfg.GetIdentityMode() != callertable.ModeTable || len(cfg.GetCallers()) == 0 {
		t.Errorf("a strict service: %q %v", cfg.GetIdentityMode(), cfg.GetCallers())
	}
	if i := c.info(); i.GetIdentityMode() != statemodel.IdentityModeStrict {
		t.Errorf("the mode of a strict service: %v", i)
	}
}

// TestServiceIdentityCertLimit (ADR-0104 item 9): in the mode certificate the limit counts the rows, not the callers;
// the metric has the number of the rows.
func TestServiceIdentityCertLimit(t *testing.T) {
	c := newCertEnv(t)
	if res := c.changeSet(c.laptop, op(&raftv1.PutProfile{Id: c.prf, Name: "web", OutageBudgetMs: 24 * 3600_000,
		BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto", GroupIds: []string{c.dev}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c.enroll(c.value, "web2") // a second caller: the table has more callers than the mode certificate has rows
	defer func(m int) { fsm.MaxIdentityCallers = m }(fsm.MaxIdentityCallers)
	rows := len(c.config().GetCallers())
	fsm.MaxIdentityCallers = rows
	if cfg := c.config(); !cfg.GetIdentity() || cfg.GetIdentityMode() != callertable.ModeCertificate {
		t.Errorf("the mode certificate at the limit of the rows: %v %q", cfg.GetIdentity(), cfg.GetIdentityMode())
	}
	c.warmUpEnd(time.Now().Add(time.Hour).UnixMilli()) // the table has more callers than rows
	if cfg := c.config(); cfg.GetIdentity() {
		t.Errorf("the table over the limit: %v", cfg.GetCallers())
	}
	if i := c.info(); i.GetIdentityState() != identityWaits || i.GetIdentityWaits() != waitsLimit {
		t.Errorf("the state over the limit: %v", i)
	}
}

// TestServiceIdentityCertAgreement (plan 77 §6): two server nodes make the same bundle (the same rows, mode and path):
// a second build of the same state gives the same hash of the bundle.
func TestServiceIdentityCertAgreement(t *testing.T) {
	c := newCertEnv(t)
	if res := c.changeSet(c.laptop, op(&raftv1.SetGroupMembers{GroupId: c.dev})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	dropConfigCache(c.env)
	snap, err := c.srv.config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// A second build from the same state, as on another server node (the builder has no state of the node: maps
	// in a random order must not change the bundle).
	snap2, err := c.srv.build(context.Background(), c.state, snap.index)
	if err != nil {
		t.Fatal(err)
	}
	a, b := snap.bundles[c.web.id], snap2.bundles[c.web.id]
	if a == nil || b == nil || !slices.Equal(a.GetConfigHash(), b.GetConfigHash()) {
		t.Errorf("the hash of the bundle differs")
	}
	if a.GetServices()[0].GetIdentityMode() != callertable.ModeCertificate || len(a.GetServices()[0].GetCallers()) < 2 {
		t.Errorf("the bundle: %v", a.GetServices()[0])
	}
}

// TestIdentityOracle (plan 77 §6, ADR-0104 task 1): after each change, for each certificate that can exist (the
// current entitlement of each subject, each old entitlement, and the certificates of the local queue of a node from
// the host numbers of its IP pool lease with the groups of the token and the name of a device of the profile), the
// identity of the mode certificate is a subset of the identity of the table of today (the same kind, device, node
// and login, or unknown; the groups a subset).
func TestIdentityOracle(t *testing.T) {
	c := newCertEnv(t)
	ctx := context.Background()
	if err := c.srv.KeepLease(ctx, 8); err != nil {
		t.Fatal(err)
	}
	if res := c.changeSet(c.laptop, op(&raftv1.PutProfile{Id: c.prf, Name: "web", OutageBudgetMs: 24 * 3600_000,
		BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto", GroupIds: []string{c.dev}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	web2 := c.enroll(c.value, "web2")
	web3 := c.enroll(c.value, "web3")
	type cert struct {
		what string
		peer *callertable.PeerCert
		src  []netip.Addr
	}
	var certs []cert
	seen := map[string]bool{}
	collect := func(step string) {
		t.Helper()
		ids, err := column(ctx, c.state, `SELECT id FROM devices UNION ALL SELECT id FROM nodes ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			e, err := statemodel.Entitlement(ctx, c.state, id)
			if err != nil || e == nil || !e.GetOperational() {
				continue
			}
			p, src := peerOf(t, e)
			k := fmt.Sprint(p.Name, p.Key, p.Groups, p.Networks)
			if !seen[k] {
				seen[k] = true
				certs = append(certs, cert{step + ": " + id, p, src})
			}
		}
		// Question 660: a certificate of the local queue: the groups of the token, the name of the enroller equal to
		// the label of a device of the profile, a host number of the lease.
		tok, err := column(ctx, c.state, `SELECT id FROM tokens WHERE profile_id = ?`, c.prf)
		if err != nil || len(tok) == 0 {
			t.Fatal(err)
		}
		te, err := statemodel.Entitlement(ctx, c.state, tok[0])
		if err != nil || te == nil {
			t.Fatal(err)
		}
		hosts, err := column(ctx, c.state, `SELECT host_number FROM ip_leases ORDER BY host_number`)
		if err != nil || len(hosts) == 0 {
			t.Fatalf("the lease: %v %v", hosts, err)
		}
		nw, _ := c.srv.network(ctx)
		for _, h := range hosts {
			var num uint32
			if _, err := fmt.Sscan(h, &num); err != nil {
				t.Fatal(err)
			}
			a4, a6, err := statemodel.HostAddrs(nw.cidr4, nw.cidr6, num)
			if err != nil {
				t.Fatal(err)
			}
			p := &callertable.PeerCert{Name: "web2." + nw.zone, Key: []byte("queue"), Groups: te.GetGroups(),
				Networks: []netip.Prefix{netip.PrefixFrom(a4, nw.cidr4.Bits()), netip.PrefixFrom(a6, nw.cidr6.Bits())}}
			k := fmt.Sprint(p.Name, p.Groups, p.Networks)
			if !seen[k] {
				seen[k] = true
				certs = append(certs, cert{step + ": queue " + h, p, []netip.Addr{a4, a6}})
			}
		}
	}
	check := func(step string) {
		t.Helper()
		collect(step)
		dropConfigCache(c.env)
		snap, err := c.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var cfg *apiv1.ServiceConfig
		for _, s := range snap.bundles[c.web.id].GetServices() {
			if s.GetServiceId() == c.svc {
				cfg = s
			}
		}
		if cfg == nil || cfg.GetIdentityMode() != callertable.ModeCertificate {
			t.Fatalf("%s: the mode: %v", step, cfg)
		}
		// The table of today from the same state.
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
		for _, x := range certs {
			for _, a := range x.src {
				n, o := newT.Lookup(a, x.peer), oldT.Lookup(a, x.peer)
				if n.Kind == serviceid.KindUnknown {
					continue
				}
				if n.Kind != o.Kind || n.Device != o.Device || n.Node != o.Node || n.Login != o.Login {
					t.Errorf("%s: the certificate %s from %s: the mode certificate %+v, the table %+v", step, x.what, a, n, o)
					continue
				}
				for _, g := range n.Groups {
					if !slices.Contains(o.Groups, g) {
						t.Errorf("%s: the certificate %s from %s: the group %s is not in the table %+v", step, x.what, a,
							g, o)
					}
				}
			}
		}
	}
	var user string
	if err := c.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, c.laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	check("start")
	for _, s := range []struct {
		step string
		ops  []*raftv1.Operation
	}{
		{"a removed group of a user", []*raftv1.Operation{op(&raftv1.SetGroupMembers{GroupId: c.dev})}},
		{"the group again", []*raftv1.Operation{op(&raftv1.SetGroupMembers{GroupId: c.dev, UserIds: []string{user}})}},
		{"a group removed from the profile", []*raftv1.Operation{op(&raftv1.PutProfile{Id: c.prf, Name: "web",
			OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto"})}},
		{"a rename", []*raftv1.Operation{op(&raftv1.RenameDevice{DeviceId: web2.id, Name: "web2b"}),
			op(&raftv1.SetDeviceGroups{DeviceId: web2.id, GroupIds: []string{c.dev}})}},
		{"a revocation", []*raftv1.Operation{op(&raftv1.SetDeviceState{DeviceId: web3.id, State: "revoked"})}},
		{"a rule to any", []*raftv1.Operation{op(&raftv1.SetPolicy{Text: "allow from any to group:share-git tcp/443\n" +
			"allow from any to any icmp\n"})}},
		{"a suspension", []*raftv1.Operation{op(&raftv1.SetDeviceState{DeviceId: web2.id, State: "suspended"})}},
	} {
		if res := c.changeSet(c.laptop, s.ops...); res.Rejected() {
			t.Fatalf("%s: %s", s.step, res.Reason)
		}
		check(s.step)
	}
	// A new device of the audience after the reductions.
	web4 := c.enroll(c.value, "web4")
	if res := c.changeSet(c.laptop, op(&raftv1.SetDeviceGroups{DeviceId: web4.id, GroupIds: []string{c.dev}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	check("a new device")
	if len(certs) < 10 {
		t.Errorf("only %d certificates", len(certs))
	}
}
