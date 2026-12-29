package server

import (
	"bytes"
	"context"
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
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestServiceCallers (plan 64 §6, §7, §9, ADR-0095): the bundle of the host of a service with the identity has the
// table of its callers: each source that a rule of the identity admits, with its addresses, its kind, its names, the
// login of its user, only the groups of the audience and its Nebula key. Without the option, without the capability
// of the host, or for a source that no rule admits, there is no row.
func TestServiceCallers(t *testing.T) {
	e, laptop, web, svc := serviceEnv(t)
	ctx := context.Background()
	callers := func() []*apiv1.ServiceCaller {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s := snap.bundles[web.id].GetServices()
		if len(s) != 1 {
			t.Fatalf("services of the host: %v", s)
		}
		return s[0].GetCallers()
	}
	var share string
	if err := e.state.QueryRow(`SELECT id FROM groups WHERE name = 'share-git'`).Scan(&share); err != nil {
		t.Fatal(err)
	}
	put := func(identity bool) {
		t.Helper()
		if res := e.changeSet(laptop, op(&raftv1.PutService{Id: svc, Name: "gitlab", HostIds: []string{web.id},
			Ports: []uint32{443}, Groups: []string{share}, ZoneNames: []string{"git"}, Identity: identity})); res.Rejected() {
			t.Fatal(res.Reason)
		}
	}
	setFeatures := func(f ...string) {
		t.Helper()
		if _, err := e.state.Exec(`UPDATE device_postures SET features = ? WHERE device_id = ?`, strings.Join(f, "\n"),
			web.id); err != nil {
			t.Fatal(err)
		}
		// A report changes the state without a change set here: no cache of the configuration.
		e.srv.cacheMu.Lock()
		e.srv.cache = nil
		e.srv.cacheMu.Unlock()
	}
	setFeatures(devfeature.ServiceProxy, devfeature.ServiceIdentity)
	if c := callers(); len(c) != 0 {
		t.Errorf("a service without the identity: %v", c)
	}
	// Plan 74 step f: the effective identity of the caller in the admin list, as for a Kubernetes publication.
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	effective := func(want string) {
		t.Helper()
		r, err := (&adminService{e.srv}).ListDeviceServices(sctx, connect.NewRequest(&apiv1.ListDeviceServicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		i := r.Msg.GetServices()[0].GetIdentities()[0]
		if got := strings.TrimSuffix(i.GetIdentityState()+" "+i.GetIdentityWaits(), " "); got != want {
			t.Errorf("the effective identity: %q, want %q", got, want)
		}
	}
	effective("off")
	put(true)
	effective("active")
	c := callers()
	if len(c) != 1 {
		t.Fatalf("callers: %v", c)
	}
	var name, login, ip4, ip6 string
	var key []byte
	if err := e.state.QueryRow(`SELECT d.name, u.login, d.nebula_pubkey FROM devices d JOIN users u
		ON u.id = d.owner_user_id WHERE d.id = ?`, laptop.id).Scan(&name, &login, &key); err != nil {
		t.Fatal(err)
	}
	var cidr4, cidr6 string
	var host uint32
	if err := e.state.QueryRow(`SELECT n.cidr4, n.cidr6, d.host_number FROM devices d JOIN networks n
		ON n.id = d.network_id WHERE d.id = ?`, laptop.id).Scan(&cidr4, &cidr6, &host); err != nil {
		t.Fatal(err)
	}
	a4, a6, err := statemodel.LeaseAddrs(cidr4, cidr6, host)
	if err != nil {
		t.Fatal(err)
	}
	ip4, ip6 = a4.String(), a6.String()
	got := c[0]
	if got.GetKind() != "device" || got.GetName() != name || got.GetCertName() != name+"."+login+".home.internal" ||
		got.GetLogin() != login || strings.Join(got.GetGroups(), ",") != "dev" || !bytes.Equal(got.GetNebulaPubkey(), key) ||
		got.GetIp4() != ip4 || got.GetIp6() != ip6 {
		t.Errorf("the caller laptop: %v (want %s %s %s %s)", got, name, login, ip4, ip6)
	}
	if !snapService(t, e, web.id).GetIdentity() {
		t.Error("the service config has no identity")
	}
	if r, err := (&adminService{e.srv}).ListDeviceServices(sctx,
		connect.NewRequest(&apiv1.ListDeviceServicesRequest{})); err != nil || !r.Msg.GetServices()[0].GetIdentity() {
		t.Errorf("the admin list does not show the option: %v, %v", r, err)
	}
	// The host does not report the capability: no table.
	setFeatures(devfeature.ServiceProxy)
	if c := callers(); len(c) != 0 {
		t.Errorf("a host without device/service-identity: %v", c)
	}
	effective("waits capability")
	setFeatures(devfeature.ServiceProxy, devfeature.ServiceIdentity)
	// Plan 74 step f: more callers than the limit: no table (no cut), and the identity waits.
	fsm.MaxIdentityCallers = 0
	if c := callers(); len(c) != 0 || snapService(t, e, web.id).GetIdentity() {
		t.Errorf("a table over the limit: %v", c)
	}
	effective("waits limit")
	fsm.MaxIdentityCallers = 2000
	setFeatures(devfeature.ServiceProxy, devfeature.ServiceIdentity) // a new configuration (no cache)
	// A source that no rule admits: the policy without dev.
	if res := e.changeSet(laptop, op(&raftv1.SetPolicy{Text: "allow from any to any icmp\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if c := callers(); len(c) != 0 {
		t.Errorf("no rule of the service: %v", c)
	}
	if res := e.changeSet(laptop, op(&raftv1.SetPolicy{Text: "allow from group:dev to group:share-git tcp/443\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	put(false)
	if c := callers(); len(c) != 0 {
		t.Errorf("the option off again: %v", c)
	}
	effective("off")
}

func snapService(t *testing.T, e *env, host string) *apiv1.ServiceConfig {
	t.Helper()
	snap, err := e.srv.config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap.bundles[host].GetServices()[0]
}

// TestServiceIdentityFollowsTheGroups (S-470): a service of a device of a user has the identity of the caller only
// when each of its groups comes from an offer with the option. An offer without the option (here with approval none)
// gives no table of the callers when another offer of the same user has the option.
func TestServiceIdentityFollowsTheGroups(t *testing.T) {
	e, laptop, _, _ := serviceEnv(t)
	ctx := context.Background()
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	gx, gy, sx, sy := mustID(ids.Group), mustID(ids.Group), mustID(ids.Group), mustID(ids.Group)
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gx, Name: "eng"}),
		op(&raftv1.CreateGroup{Id: gy, Name: "staff"}), op(&raftv1.CreateGroup{Id: sx, Name: "share-eng"}),
		op(&raftv1.CreateGroup{Id: sy, Name: "share-misc"}),
		op(&raftv1.SetGroupMembers{GroupId: gx, UserIds: []string{user}}),
		op(&raftv1.SetGroupMembers{GroupId: gy, UserIds: []string{user}}),
		op(&raftv1.SetDeviceServices{Mode: fsm.ServicesAll}),
		op(&raftv1.PutServiceOffer{TargetKind: "group", TargetId: gx, Groups: []string{sx}, Max: 2, Approval: "none", LifetimeMs: time.Hour.Milliseconds(),
			Identity: true}),
		op(&raftv1.PutServiceOffer{TargetKind: "group", TargetId: gy, Groups: []string{sy}, Max: 2, Approval: "none",
			LifetimeMs: time.Hour.Milliseconds()}),
		op(&raftv1.SetPolicy{Text: "allow from group:dev to group:share-eng tcp/443\n" +
			"allow from group:dev to group:share-misc tcp/443\nallow from any to any icmp\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.state.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) SELECT ?, network_id, id, 1, 0, x'', ? FROM nodes LIMIT 1`, laptop.id,
		devfeature.ServiceProxy+"\n"+devfeature.ServiceIdentity); err != nil {
		t.Fatal(err)
	}
	var at int64
	for _, s := range []struct{ name, group string }{{"x", "share-eng"}, {"y", "share-misc"}} {
		at = max(at+1, time.Now().UnixMilli())
		r := &signv1.DeviceServiceRequest{Version: 1, NetworkId: e.net.NetworkID, TimeMs: at, DeviceId: laptop.id,
			Name: s.name, Ports: []uint32{443}, Groups: []string{s.group}}
		signed, err := sign.SignMessage(sign.PurposeServiceRequest, r, laptop.signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := laptop.client.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{
			Request: signed})); err != nil {
			t.Fatalf("the service %s: %v", s.name, err)
		}
	}
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*apiv1.ServiceConfig{}
	for _, c := range snap.bundles[laptop.id].GetServices() {
		got[c.GetName()] = c
	}
	if x := got["x"]; x == nil || !x.GetIdentity() {
		t.Errorf("the service of the offer with the identity: %v", x)
	}
	if y := got["y"]; y == nil || y.GetIdentity() || len(y.GetCallers()) != 0 {
		t.Errorf("the service of the offer without the identity: %v", y)
	}
}

// TestServiceIdentityOwnRule (S-610): the audience own gives the identity of the caller without the option, but only for
// the devices of the same user, and only while an offer has own. The flag of the service stays when the offer loses
// own: the host then gets no table, the state identity-off and no statement, not the table of all callers.
func TestServiceIdentityOwnRule(t *testing.T) {
	e, laptop, _, _ := serviceEnv(t)
	ctx := context.Background()
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	gx, sx := mustID(ids.Group), mustID(ids.Group)
	offer := func(own bool) *raftv1.PutServiceOffer {
		return &raftv1.PutServiceOffer{TargetKind: "group", TargetId: gx, Groups: []string{sx}, Max: 2, Approval: "none",
			LifetimeMs: time.Hour.Milliseconds(), Own: own}
	}
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gx, Name: "eng"}),
		op(&raftv1.CreateGroup{Id: sx, Name: "share-eng"}),
		op(&raftv1.SetGroupMembers{GroupId: gx, UserIds: []string{user}}),
		op(&raftv1.SetDeviceServices{Mode: fsm.ServicesAll}), op(offer(true)),
		op(&raftv1.SetPolicy{Text: "allow from any to group:share-eng tcp/443\nallow from any to any icmp\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.state.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) SELECT ?, network_id, id, 1, 0, x'', ? FROM nodes LIMIT 1`, laptop.id,
		devfeature.ServiceProxy+"\n"+devfeature.ServiceIdentity+"\n"+devfeature.ServiceIdentityTCP); err != nil {
		t.Fatal(err)
	}
	r, err := sign.SignMessage(sign.PurposeServiceRequest, &signv1.DeviceServiceRequest{Version: 1,
		NetworkId: e.net.NetworkID, TimeMs: time.Now().UnixMilli(), DeviceId: laptop.id, Name: "preview",
		Ports: []uint32{443}, Groups: []string{"share-eng"}, Own: true}, laptop.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.client.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{Request: r})); err != nil {
		t.Fatal(err)
	}
	c := snapService(t, e, laptop.id)
	if !c.GetIdentity() || c.GetSignedState() != "possible" {
		t.Fatalf("with own: %v %q", c.GetIdentity(), c.GetSignedState())
	}
	for _, x := range c.GetCallers() {
		if x.GetName() == "web1" {
			t.Errorf("a device of another owner in the table of own: %v", x)
		}
	}
	permitted := func() (ok bool) {
		t.Helper()
		if err := e.state.QueryRow(`SELECT `+qServiceIdentityPermitted+` FROM service_identities i JOIN services s
			ON s.id = i.service_id WHERE i.id = ?`, c.GetIdentityId()).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !permitted() {
		t.Error("with own: no statement")
	}
	if res := e.changeSet(laptop, op(offer(false))); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c = snapService(t, e, laptop.id)
	if c.GetIdentity() || len(c.GetCallers()) != 0 || c.GetSignedState() != "identity-off" {
		t.Errorf("the offer lost own: identity %v, %d callers, state %q", c.GetIdentity(), len(c.GetCallers()), c.GetSignedState())
	}
	if permitted() {
		t.Error("the offer lost own: still a statement of the signing key")
	}
}
