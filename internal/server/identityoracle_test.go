package server

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// The oracle of ADR-0104 (plan 77 §6): a network with three services (the audience of a group on web1, the audience
// own of alice on her laptop, a rule to any on web1), and steps that change the state through the real commands.
// After each step, for each certificate that can exist (each old and current entitlement of each device and node, the
// certificates of the local queue of a node from the host numbers of its lease with the groups of each token that the
// network had), the identity of the mode certificate is a subset of the identity of the table of today: the same
// kind, device, node and login, or unknown; the groups a subset.

type oracleCert struct {
	what string
	peer *callertable.PeerCert
	src  []netip.Addr
}

type oracleService struct{ name, host, id, only string }

type idOracle struct {
	*certEnv
	alice, bob, idp, gk, managed string
	gkKey                        sign.Signer
	services                     []oracleService
	certs                        []oracleCert
	seen                         map[string]bool
	tokens                       map[string][]string // the groups of each token that the network had
	devs                         map[string]*agent   // by a name of the test
	n                            int                 // for new names
	member, onProfile, toAny     bool
	lapsed, restricted           bool
	queue                        *agent // the device in the local queue
	released                     string // the address of a released host number that no device has
	raft                         Raft   // with quorum
	watch                        string // the address of the queue certificates of stopsWatch
	// The results of the checks: the lookups with an identity of the mode certificate, by service; and the
	// certificates with the service that only the rows and no_cert_hosts stop (without them, the identity would be
	// larger than the table), of the last check and of the check before it.
	known             map[string]int
	stopped, stopped0 map[string]bool
}

const oracleHour = 3600_000

func (o *idOracle) profile() *raftv1.Operation {
	p := &raftv1.PutProfile{Id: o.prf, Name: "web", OutageBudgetMs: 24 * oracleHour,
		BootstrapLifetimeMs: 90 * 24 * oracleHour, ApprovalMode: "auto"}
	if o.onProfile {
		p.GroupIds = []string{o.dev}
	}
	return op(p)
}

func (o *idOracle) policy() *raftv1.Operation {
	from := "group:dev"
	if o.toAny {
		from = "any"
	}
	return op(&raftv1.SetPolicy{Text: "allow from " + from + " to group:share-git tcp/443\n" +
		"allow from any to group:share-any tcp/443\nallow from any to group:share-own tcp/443\n" +
		"allow from any to any icmp\n"})
}

func (o *idOracle) members() *raftv1.Operation {
	users := []string{o.bob}
	if o.member {
		users = append(users, o.alice)
	}
	return op(&raftv1.SetGroupMembers{GroupId: o.dev, UserIds: users})
}

// change applies a change set of the owner; the result is false when the state machine refuses it.
func (o *idOracle) change(ops ...*raftv1.Operation) bool {
	o.t.Helper()
	res := o.changeSet(o.laptop, ops...)
	if res.Rejected() {
		o.t.Logf("refused: %s", res.Reason)
	}
	return !res.Rejected()
}

// command applies a command of the node.
func (o *idOracle) command(typ raftv1.CommandType, m proto.Message) {
	o.t.Helper()
	entry, err := nodeCommand(o.srv.signer, o.srv.cfg.NodeID, typ, m)
	if err == nil {
		err = o.srv.apply(context.Background(), entry)
	}
	if err != nil {
		o.t.Fatal(err)
	}
}

// token makes a token of the profile web with the host number of ip4 (empty: any) and returns its ID and its value.
func (o *idOracle) token(mode, ip4 string) (id, value string) {
	o.t.Helper()
	id = mustID(ids.Token)
	value, _ = NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if !o.change(op(&raftv1.CreateToken{Id: id, Hash: h[:], Kind: "profile", ProfileId: o.prf, ApprovalMode: mode,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: o.proofKey(value), Ip4: ip4, MaxUses: 1})) {
		o.t.Fatal("the token")
	}
	return id, value
}

func (o *idOracle) name(prefix string) string {
	o.n++
	return fmt.Sprintf("%s%d", prefix, o.n)
}

func newIDOracle(t *testing.T) *idOracle {
	t.Helper()
	o := &idOracle{certEnv: newCertEnv(t), seen: map[string]bool{}, tokens: map[string][]string{}, devs: map[string]*agent{},
		known: map[string]int{}, member: true, onProfile: true}
	o.raft = o.srv.cfg.Raft
	ctx := context.Background()
	if _, err := o.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	if err := o.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, o.laptop.id).Scan(&o.alice); err != nil {
		t.Fatal(err)
	}
	if err := o.srv.KeepLease(ctx, 8); err != nil {
		t.Fatal(err)
	}
	o.bob, o.idp, o.gk, o.managed = mustID(ids.User), mustID(ids.Idp), mustID(ids.Gatekeeper), mustID(ids.Group)
	eng, own, anyone := mustID(ids.Group), mustID(ids.Group), mustID(ids.Group)
	svc := mustID(ids.DeviceService)
	o.gkKey, _, _ = sign.GenerateEd25519()
	if !o.change(op(&raftv1.CreateUser{Id: o.bob, Login: "bob", DisplayName: "Bob"})) {
		t.Fatal("bob")
	}
	if _, err := o.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	if !o.change(op(&raftv1.CreateGroup{Id: eng, Name: "eng"}), op(&raftv1.CreateGroup{Id: own, Name: "share-own"}),
		op(&raftv1.CreateGroup{Id: anyone, Name: "share-any"}), op(&raftv1.CreateGroup{Id: o.managed, Name: "managed"}),
		op(&raftv1.SetGroupMembers{GroupId: eng, UserIds: []string{o.alice}}), o.members(), o.profile(),
		op(&raftv1.PutIdp{Id: o.idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
			LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "browser",
				ClientId: "mg", Auth: "none"}}}),
		op(&raftv1.SetUserIdp{UserId: o.bob, IdpId: o.idp, IdpKey: "sub-bob"}),
		op(&raftv1.SetDeviceServices{Mode: fsm.ServicesAll}),
		op(&raftv1.PutServiceOffer{TargetKind: "group", TargetId: eng, Groups: []string{own}, Max: 2, Approval: "none",
			LifetimeMs: oracleHour, Own: true}),
		op(&raftv1.PutService{Id: svc, Name: "open", HostIds: []string{o.web.id}, Ports: []uint32{443},
			Groups: []string{anyone}, Identity: true}), o.policy(),
		&raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{Id: o.gk,
			Name: "wonko", PublicKey: o.gkKey.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group",
				ScopeId: o.managed, Mode: "verdict", ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}}) {
		t.Fatal("the change set of the oracle")
	}
	// The service of the audience own on the laptop of alice.
	if _, err := o.state.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) SELECT ?, network_id, id, 1, 0, x'', '' FROM nodes LIMIT 1`, o.laptop.id); err != nil {
		t.Fatal(err)
	}
	setHostFeatures(t, o.env, o.laptop.id, devfeature.ServiceProxy, devfeature.ServiceIdentity,
		devfeature.ServiceIdentityCert)
	r, err := sign.SignMessage(sign.PurposeServiceRequest, &signv1.DeviceServiceRequest{Version: 1,
		NetworkId: o.net.NetworkID, TimeMs: time.Now().UnixMilli(), DeviceId: o.laptop.id, Name: "preview",
		Ports: []uint32{443}, Groups: []string{"share-own"}, Own: true}, o.laptop.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.laptop.client.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{Request: r})); err != nil {
		t.Fatal(err)
	}
	for _, s := range []oracleService{{name: "gitlab", host: o.web.id}, {name: "open", host: o.web.id},
		{name: "preview", host: o.laptop.id, only: "alice"}} {
		if err := o.state.QueryRow(`SELECT i.id FROM service_identities i JOIN services s ON s.id = i.service_id
			WHERE s.name = ? AND i.device_id = ?`, s.name, s.host).Scan(&s.id); err != nil {
			t.Fatalf("the service %s: %v", s.name, err)
		}
		o.services = append(o.services, s)
	}
	for _, n := range []string{"web2", "web3", "web4"} {
		o.devs[n] = o.enroll(o.value, n)
	}
	o.devs["desk"] = o.enroll(o.makeUserToken(o.laptop, o.alice, "auto"), "desk")
	o.devs["bobpc"] = o.enroll(o.makeUserToken(o.laptop, o.bob, "auto"), "bobpc")
	o.devs["bobpad"] = o.enroll(o.makeUserToken(o.laptop, o.bob, "auto"), "bobpad")
	if !o.change(op(&raftv1.SetDeviceGroups{DeviceId: o.devs["bobpad"].id, GroupIds: []string{o.managed}})) {
		t.Fatal("the group managed")
	}
	o.check("start")
	return o
}

func (o *idOracle) add(c oracleCert) {
	k := fmt.Sprint(c.peer.Name, c.peer.Key, c.peer.Groups, c.peer.Networks)
	if !o.seen[k] {
		o.seen[k] = true
		o.certs = append(o.certs, c)
	}
}

// addAgent adds the operational certificate of an enrollment as it is.
func (o *idOracle) addAgent(what string, a *agent) {
	o.t.Helper()
	x := parseCert(o.t, a.resp.GetCerts().GetOperationalCert())
	c := oracleCert{what: what, peer: &callertable.PeerCert{Name: x.Name(), Key: x.PublicKey(), Groups: x.Groups(),
		Networks: x.Networks(), UnsafeNetworks: x.UnsafeNetworks()}}
	for _, n := range x.Networks() {
		c.src = append(c.src, n.Addr())
	}
	o.add(c)
}

// collect adds the certificates that a node can issue from the state of now.
func (o *idOracle) collect(step string) {
	t, ctx := o.t, context.Background()
	t.Helper()
	list, err := column(ctx, o.state, `SELECT id FROM devices UNION ALL SELECT id FROM nodes ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range list {
		e, err := statemodel.Entitlement(ctx, o.state, id)
		if err != nil || e == nil || !e.GetOperational() {
			continue
		}
		p, src := peerOf(t, e)
		o.add(oracleCert{step + ": " + id, p, src})
	}
	// Question 660: the certificates of the local queue: the groups of the token, the name of the enroller (the label
	// of a device of the profile, and another one), each host number of the lease. A token keeps its old groups: a
	// signature on the entitlement of a revoked token, or of a token before a change of its profile, is still valid.
	toks, err := column(ctx, o.state, `SELECT id FROM tokens WHERE kind = 'profile'`)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range toks {
		if e, err := statemodel.Entitlement(ctx, o.state, id); err == nil && e != nil && len(e.GetGroups()) > 0 {
			o.tokens[strings.Join(e.GetGroups(), ",")] = e.GetGroups()
		}
	}
	if len(o.tokens) == 0 {
		t.Fatal("no entitlement of a token")
	}
	hosts, err := column(ctx, o.state, `SELECT host_number FROM ip_leases ORDER BY host_number`)
	if err != nil || len(hosts) == 0 {
		t.Fatalf("the lease: %v %v", hosts, err)
	}
	nw, err := o.srv.network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		var num uint32
		if _, err := fmt.Sscan(h, &num); err != nil {
			t.Fatal(err)
		}
		a4, a6, err := statemodel.HostAddrs(nw.cidr4, nw.cidr6, num)
		if err != nil {
			t.Fatal(err)
		}
		for _, groups := range o.tokens {
			for _, label := range []string{"web2", "other"} {
				o.add(oracleCert{step + ": queue " + h, &callertable.PeerCert{Name: label + "." + nw.zone, Key: []byte("queue"),
					Groups: groups, Networks: []netip.Prefix{netip.PrefixFrom(a4, nw.cidr4.Bits()),
						netip.PrefixFrom(a6, nw.cidr6.Bits())}}, []netip.Addr{a4, a6}})
			}
		}
	}
}

// larger reports how the identity n is more than the identity o of the table of today (empty: a subset).
func larger(n, o *serviceid.Identity) string {
	if n.Kind == serviceid.KindUnknown {
		return ""
	}
	if n.Kind != o.Kind || n.Device != o.Device || n.Node != o.Node || n.Login != o.Login {
		return "another identity"
	}
	for _, g := range n.Groups {
		if !slices.Contains(o.Groups, g) {
			return "the group " + g
		}
	}
	return ""
}

// check compares the mode certificate with the table of today for each certificate and each service.
func (o *idOracle) check(step string) {
	t, ctx := o.t, context.Background()
	t.Helper()
	o.collect(step)
	o.stopped, o.stopped0 = map[string]bool{}, o.stopped
	// The view has the local queue of the node; the other server nodes have only the state.
	view, err := o.srv.view(ctx)
	if err != nil {
		t.Fatal(err)
	}
	o.compare(step, view)
	if view != o.env.state {
		o.compare(step+" (without the queue)", o.env.state)
	}
}

// compare is the check of one database: the configuration and the table of today from the same state.
func (o *idOracle) compare(step string, view *sql.DB) {
	t, ctx := o.t, context.Background()
	t.Helper()
	var index uint64
	if err := view.QueryRow(`SELECT applied_index FROM fsm_state`).Scan(&index); err != nil {
		t.Fatal(err)
	}
	dropConfigCache(o.env)
	snap, err := o.srv.build(ctx, view, index)
	if err != nil {
		t.Fatal(err)
	}
	nw, err := o.srv.network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	model, err := statemodel.Model(ctx, view, nw.id, nw.zone, o.srv.cfg.APIPort)
	if err != nil {
		t.Fatal(err)
	}
	text, err := statemodel.Policy(ctx, view, nw.id)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	out, err := policy.Compile(pol, model)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := statemodel.LoadCallerKeys(ctx, view)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range o.services {
		var cfg *apiv1.ServiceConfig
		for _, c := range snap.bundles[s.host].GetServices() {
			if c.GetIdentityId() == s.id {
				cfg = c
			}
		}
		if cfg == nil || !cfg.GetIdentity() || cfg.GetIdentityMode() != callertable.ModeCertificate ||
			cfg.GetCertPath().GetOnlyLogin() != s.only {
			t.Fatalf("%s: the service %s: %v", step, s.name, cfg)
		}
		oldT := callertable.TableOf("net", s.name, keys.ServiceCallers(model, out.Hosts[s.id], s.id, s.only))
		newT := callertable.TableOf("net", s.name, cfg.GetCallers()).WithCert(cfg.GetIdentityMode(), cfg.GetCertPath())
		bare := proto.Clone(cfg.GetCertPath()).(*apiv1.IdentityCertPath)
		bare.NoCertHosts = nil
		noRows := callertable.TableOf("net", s.name, nil).WithCert(cfg.GetIdentityMode(), bare)
		for _, x := range o.certs {
			for _, a := range x.src {
				n, old := newT.Lookup(a, x.peer), oldT.Lookup(a, x.peer)
				if n.Kind != serviceid.KindUnknown {
					o.known[s.name]++
				}
				if larger(noRows.Lookup(a, x.peer), old) != "" {
					o.stopped[s.name+" "+a.String()+" "+x.what+" "+x.peer.Name] = true
				}
				if why := larger(n, old); why != "" {
					t.Errorf("%s: %s: the certificate %s (%s) from %s: %s: the mode certificate %+v, the table %+v", step,
						s.name, x.what, x.peer.Name, a, why, n, old)
				}
			}
		}
	}
}

// oracleStep changes the state; it reports whether it changed something.
type oracleStep struct {
	name string
	stop int
	run  func(o *idOracle) bool
}

// The certificates that only the rows or no_cert_hosts stop after a step (TestIdentityOracle checks that the step is
// not empty).
const (
	stopsNone  = iota // the step takes no right away
	stopsNew          // a certificate that was good before the step
	stopsWatch        // a certificate of the address idOracle.watch: the identity never was good for it
)

// state is the state of a device.
func (o *idOracle) deviceState(a *agent) string {
	var s string
	_ = o.env.state.QueryRow(`SELECT state FROM devices WHERE id = ?`, a.id).Scan(&s)
	return s
}

func (o *idOracle) verdict(state string) bool {
	o.t.Helper()
	r, err := o.gkClient(o.gkKey).SetVerdicts(context.Background(), connect.NewRequest(signedBatch(o.t, o.gkKey,
		&signv1.GatekeeperVerdictBatch{Version: 1, NetworkId: o.net.NetworkID, GatekeeperId: o.gk,
			TimeMs: time.Now().UnixMilli(), Verdicts: []*signv1.GatekeeperVerdict{{DeviceId: o.devs["bobpad"].id,
				State: state, Reason: "no-agent"}}})))
	if err != nil {
		o.t.Logf("the verdict: %v", err)
		return false
	}
	return r.Msg.GetResults()[0].GetResult() == "applied"
}

// rotate rotates the keys of a device through the agent API.
func (o *idOracle) rotate(a *agent) bool {
	t := o.t
	t.Helper()
	var epoch uint64
	if err := o.env.state.QueryRow(`SELECT key_epoch FROM devices WHERE id = ?`, a.id).Scan(&epoch); err != nil {
		t.Fatal(err)
	}
	signer, _, _ := sign.GenerateEd25519()
	nk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rot, err := sign.SignMessage(sign.PurposeRotate, &signv1.RotateDeviceKeys{Version: 1, DeviceId: a.id,
		KeyEpoch: epoch + 1, NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: signer.Public().Key,
		TimeMs: time.Now().UnixMilli()}, a.signer, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.client.RotateKeys(context.Background(), connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rot})); err != nil {
		t.Logf("the rotation: %v", err)
		return false
	}
	a.signer = signer
	a.client = apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{o.net.TLSPin}, signer, o.net.NodeID), o.url)
	return true
}

// oracleSteps are the steps of TestIdentityOracle in their order; FuzzIdentityOracle runs them in any order.
var oracleSteps = []oracleStep{
	{"a user leaves the group", stopsNew, func(o *idOracle) bool {
		if !o.member {
			return false
		}
		o.member = false
		return o.change(o.members())
	}},
	{"the user is in the group again", stopsNone, func(o *idOracle) bool {
		if o.member {
			return false
		}
		o.member = true
		return o.change(o.members())
	}},
	{"a group removed from the profile", stopsNew, func(o *idOracle) bool {
		if !o.onProfile {
			return false
		}
		o.onProfile = false
		return o.change(o.profile())
	}},
	{"the group in the profile again", stopsNone, func(o *idOracle) bool {
		if o.onProfile {
			return false
		}
		o.onProfile = true
		return o.change(o.profile())
	}},
	{"a key rotation", stopsNew, func(o *idOracle) bool { return o.rotate(o.devs["web4"]) }},
	{"a key rotation of a device of the user of own", stopsNew, func(o *idOracle) bool { return o.rotate(o.devs["desk"]) }},
	{"a rename", stopsNew, func(o *idOracle) bool {
		return o.change(op(&raftv1.RenameDevice{DeviceId: o.devs["web2"].id, Name: o.name("web2r")}))
	}},
	{"a lapse", stopsNew, func(o *idOracle) bool {
		if o.lapsed {
			return false
		}
		now := time.Now()
		o.command(raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, &raftv1.RecordIdpLogin{UserId: o.bob, IdpId: o.idp,
			ClientKind: "browser", SealedRefreshToken: []byte("x"), TimeMs: now.UnixMilli()})
		o.command(raftv1.CommandType_COMMAND_TYPE_TAKE_REFRESHER_LEASE, &raftv1.TakeRefresherLease{TimeMs: now.UnixMilli(),
			UntilMs: now.Add(time.Minute).UnixMilli()})
		o.command(raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_REFRESH, &raftv1.RecordIdpRefresh{TimeMs: now.UnixMilli(),
			Results: []*raftv1.IdpRefreshResult{{UserId: o.bob, IdpId: o.idp, Lapse: "refused"}}})
		o.lapsed = o.deviceState(o.devs["bobpc"]) == "lapsed"
		return o.lapsed
	}},
	{"the login after the lapse", stopsNone, func(o *idOracle) bool {
		if !o.lapsed {
			return false
		}
		o.command(raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, &raftv1.RecordIdpLogin{UserId: o.bob, IdpId: o.idp,
			ClientKind: "browser", SealedRefreshToken: []byte("x"), TimeMs: time.Now().UnixMilli()})
		o.lapsed = false
		return o.deviceState(o.devs["bobpc"]) == "active"
	}},
	{"a restriction of a gatekeeper", stopsNew, func(o *idOracle) bool {
		if o.restricted || !o.verdict("restrict") {
			return false
		}
		o.restricted = true
		return true
	}},
	{"the end of the restriction", stopsNone, func(o *idOracle) bool {
		if !o.restricted || !o.verdict("ok") {
			return false
		}
		o.restricted = false
		return true
	}},
	{"a device with auto-restricted, and its promotion", stopsNone, func(o *idOracle) bool {
		_, value := o.token("auto-restricted", "")
		a := o.enroll(value, o.name("kiosk"))
		o.check("a device with auto-restricted")
		return o.change(op(&raftv1.ApproveDevice{DeviceId: a.id}))
	}},
	{"a revoked token", stopsWatch, func(o *idOracle) bool {
		id, _ := o.token("auto", "")
		o.watch = o.leaseAddr()
		o.collect("the token before its revocation")
		return o.change(op(&raftv1.RevokeToken{TokenId: id}))
	}},
	{"a device in the local queue", stopsWatch, func(o *idOracle) bool {
		if o.queue != nil {
			return false
		}
		o.srv.cfg.Raft = noQuorum{o.raft}
		defer func() { o.srv.cfg.Raft = o.raft }()
		o.queue = o.enroll(o.value, o.name("queued"))
		o.addAgent("the certificate of the queue", o.queue)
		o.watch = parseCert(o.t, o.queue.resp.GetCerts().GetOperationalCert()).Networks()[0].Addr().String()
		return true
	}},
	{"the commit of the queued device", stopsNone, func(o *idOracle) bool {
		if o.queue == nil {
			return false
		}
		if done, err := o.srv.replayQueue(context.Background()); err != nil || !done {
			o.t.Fatalf("the replay: %v %v", done, err)
		}
		a := o.queue
		o.queue = nil
		o.devs["committed"] = a
		return o.deviceState(a) == "active"
	}},
	{"a reduction of the committed device", stopsNew, func(o *idOracle) bool {
		a := o.devs["committed"]
		return a != nil && o.change(op(&raftv1.RenameDevice{DeviceId: a.id, Name: o.name("committed")}))
	}},
	{"a released host number of the lease", stopsWatch, func(o *idOracle) bool {
		o.released = o.release()
		o.watch = o.released
		return o.released != ""
	}},
	{"the released host number for another device", stopsWatch, func(o *idOracle) bool {
		if o.released == "" {
			return false
		}
		_, value := o.token("auto", o.released)
		a := o.enroll(value, o.name("reuse"))
		ip := o.released
		o.watch, o.released = ip, ""
		var got string
		_ = o.env.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, a.id).Scan(&got)
		if got != ip {
			o.t.Fatalf("the device has the address %s, want the released %s", got, ip)
		}
		return true
	}},
	{"a suspension", stopsNew, func(o *idOracle) bool {
		return o.deviceState(o.devs["web2"]) == "active" &&
			o.change(op(&raftv1.SetDeviceState{DeviceId: o.devs["web2"].id, State: "suspended"}))
	}},
	{"the end of the suspension", stopsNone, func(o *idOracle) bool {
		return o.deviceState(o.devs["web2"]) == "suspended" &&
			o.change(op(&raftv1.SetDeviceState{DeviceId: o.devs["web2"].id, State: "active"}))
	}},
	{"a revocation", stopsNew, func(o *idOracle) bool {
		return o.deviceState(o.devs["web3"]) == "active" &&
			o.change(op(&raftv1.SetDeviceState{DeviceId: o.devs["web3"].id, State: "revoked"}))
	}},
	{"the address of a revoked device for another device", stopsWatch, func(o *idOracle) bool {
		a := o.devs["web3"]
		if o.deviceState(a) != "revoked" {
			return false
		}
		var ip string
		if err := o.env.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, a.id).Scan(&ip); err != nil {
			o.t.Fatal(err)
		}
		// The reuse time of the address has come (a test: the real time is the end of each old certificate).
		if _, err := o.env.state.Exec(`UPDATE ip_allocations SET reuse_after_ms = 0 WHERE device_id IS NULL
			AND node_id IS NULL`); err != nil {
			o.t.Fatal(err)
		}
		_, value := o.token("auto", ip)
		b := o.enroll(value, o.name("web3n"))
		var got string
		_ = o.env.state.QueryRow(`SELECT ip4 FROM devices WHERE id = ?`, b.id).Scan(&got)
		if got != ip {
			o.t.Fatalf("the device has the address %s, want %s", got, ip)
		}
		o.devs["web3"], o.watch = b, ip
		return true
	}},
	{"a rule to any", stopsNone, func(o *idOracle) bool {
		if o.toAny {
			return false
		}
		o.toAny = true
		return o.change(o.policy())
	}},
	{"a rule only to the group", stopsNone, func(o *idOracle) bool {
		if !o.toAny {
			return false
		}
		o.toAny = false
		return o.change(o.policy())
	}},
	{"a new device", stopsNone, func(o *idOracle) bool { return o.enroll(o.value, o.name("new")) != nil }},
}

// leaseAddr is the address of the lowest host number of the lease.
func (o *idOracle) leaseAddr() string {
	t, ctx := o.t, context.Background()
	t.Helper()
	nw, err := o.srv.network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a4, _, err := statemodel.HostAddrs(nw.cidr4, nw.cidr6, o.leaseHost())
	if err != nil {
		t.Fatal(err)
	}
	return a4.String()
}

// leaseHost is the lowest host number of the lease: the queue takes the highest numbers.
func (o *idOracle) leaseHost() (h uint32) {
	o.t.Helper()
	if err := o.env.state.QueryRow(`SELECT min(host_number) FROM ip_leases`).Scan(&h); err != nil {
		o.t.Fatal(err)
	}
	return h
}

// release releases the lowest host number of the lease and returns its address (empty: the lease is too small, the
// collection needs one).
func (o *idOracle) release() string {
	o.t.Helper()
	if countRows(o.t, o.env, "ip_leases") < 3 {
		return ""
	}
	h, addr := o.leaseHost(), o.leaseAddr()
	o.command(raftv1.CommandType_COMMAND_TYPE_RELEASE_LEASE_HOST, &raftv1.ReleaseLeaseHost{Released: []uint32{h}})
	return addr
}

// TestIdentityOracle (plan 77 §6, ADR-0104 task 1): each step of oracleSteps in its order. Each step must change the
// state, and after each reduction a certificate must be there that only the rows or no_cert_hosts stop: the oracle
// is not empty in any case.
func TestIdentityOracle(t *testing.T) {
	o := newIDOracle(t)
	for _, s := range oracleSteps {
		if !s.run(o) {
			t.Fatalf("the step %q did not change the state", s.name)
		}
		o.check(s.name)
		found := s.stop == stopsNone
		for k := range o.stopped {
			if (s.stop == stopsNew && !o.stopped0[k]) || (s.stop == stopsWatch && strings.Contains(k, " "+o.watch+" ")) {
				found = true
			}
		}
		if !found {
			t.Errorf("after the step %q, no certificate that the rows must stop", s.name)
		}
	}
	for _, s := range o.services {
		if o.known[s.name] == 0 {
			t.Errorf("the service %s: no certificate with an identity", s.name)
		}
	}
	t.Logf("%d certificates, the identities %v", len(o.certs), o.known)
}

// FuzzIdentityOracle (plan 77 §6): the steps of the oracle in random sequences (each byte is a step, at most 24).
// fuzz-long runs it; an execution takes some seconds, because each one has its own network.
func FuzzIdentityOracle(f *testing.F) {
	index := func(names ...string) (out []byte) {
		for _, n := range names {
			i := slices.IndexFunc(oracleSteps, func(s oracleStep) bool { return s.name == n })
			if i < 0 {
				f.Fatalf("no step %q", n)
			}
			out = append(out, byte(i))
		}
		return out
	}
	f.Add(index("a device in the local queue", "a group removed from the profile", "the commit of the queued device",
		"the group in the profile again", "a reduction of the committed device"))
	f.Add(index("a restriction of a gatekeeper", "a lapse", "the end of the restriction", "the login after the lapse",
		"a key rotation", "a user leaves the group", "a key rotation of a device of the user of own"))
	f.Add(index("a released host number of the lease", "a revoked token", "a rule to any",
		"the released host number for another device", "a revocation", "the address of a revoked device for another device"))
	f.Fuzz(func(t *testing.T, seq []byte) {
		if len(seq) == 0 || len(seq) > 24 {
			t.Skip()
		}
		o := newIDOracle(t)
		for i, b := range seq {
			s := oracleSteps[int(b)%len(oracleSteps)]
			if s.run(o) {
				o.check(fmt.Sprintf("%d: %s", i, s.name))
			}
		}
	})
}
