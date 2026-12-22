package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
)

// TestServiceZone (plan 61 §3, §6, §7): the identity of a service of an admin is a host of the compiler with the
// groups of the service. A device that the policy admits to a group of the service gets its device name
// <service>.<host> and its names directly in the zone in its zone view; the host itself and any as a destination do
// not. The identity follows its host and the gate: a suspended host, or the gate off, and the names are gone.
func TestServiceZone(t *testing.T) {
	e, laptop, web, _ := serviceEnv(t)
	ctx := context.Background()
	names := func(a *agent) string {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range snap.bundles[a.id].GetDns().GetRecords() {
			if r.GetType() == "A" && (strings.HasPrefix(r.GetName(), "git.") || strings.HasPrefix(r.GetName(), "gitlab.")) {
				out = append(out, r.GetName())
			}
		}
		return strings.Join(out, " ")
	}
	if got, want := names(laptop), "git.home.internal gitlab.web1.home.internal"; got != want {
		t.Errorf("laptop (group dev): %q, want %q", got, want)
	}
	if got := names(web); got != "" {
		t.Errorf("web1 (any to any does not select the service): %q", got)
	}
	// The identity follows its host (R-07), and the gate.
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceState{DeviceId: web.id, State: "suspended"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got := names(laptop); got != "" {
		t.Errorf("laptop, host suspended: %q", got)
	}
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceState{DeviceId: web.id, State: "active"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got := names(laptop); got == "" {
		t.Errorf("laptop, host active again: no names")
	}
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceServices{Mode: fsm.ServicesOff})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got := names(laptop); got != "" {
		t.Errorf("laptop, gate off: %q", got)
	}
}

// serviceEnv makes a network with the owner device laptop in the group dev, the device web1 of a profile, and the
// service gitlab (port 443, the group share-git, the zone name git) of an admin on web1. The policy admits dev.
func serviceEnv(t *testing.T) (*env, *agent, *agent, string) {
	t.Helper()
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	prf, dev, share := mustID(ids.Profile), mustID(ids.Group), mustID(ids.Group)
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(laptop,
		op(&raftv1.CreateGroup{Id: dev, Name: "dev"}), op(&raftv1.CreateGroup{Id: share, Name: "share-git"}),
		op(&raftv1.SetGroupMembers{GroupId: dev, UserIds: []string{user}}),
		op(&raftv1.PutProfile{Id: prf, Name: "web", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000,
			ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	web := e.enroll(value, "web1")
	if _, err := e.state.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) SELECT ?, network_id, id, 1, 0, x'', ? FROM nodes LIMIT 1`, web.id,
		devfeature.ServiceProxy); err != nil {
		t.Fatal(err)
	}
	svc := mustID(ids.DeviceService)
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceServices{Mode: fsm.ServicesProfiles}),
		op(&raftv1.PutService{Id: svc, Name: "gitlab", HostIds: []string{web.id}, Ports: []uint32{443},
			Groups: []string{share}, ZoneNames: []string{"git"}}),
		op(&raftv1.SetPolicy{Text: "allow from group:dev to group:share-git tcp/443\nallow from any to any icmp\n"}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	return e, laptop, web, svc
}

// TestServiceIdentity (plan 61 §5): the host records the Nebula key of a service identity (signed with its device
// key) and gets the certificate of the identity; another device can do neither. The bundle of the host has the
// identity. The issue log of the host takes the certificate without an anomaly. A new key, and the removal of the
// service, block the old certificates (also those only in the local issue log).
func TestServiceIdentity(t *testing.T) {
	e, laptop, web, svc := serviceEnv(t)
	ctx := context.Background()
	var identity string
	if err := e.state.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, svc).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	var at int64
	keys := func(a *agent) ([]byte, *signv1.Signed) {
		t.Helper()
		pub, _, err := pki.NewNebulaKey()
		if err != nil {
			t.Fatal(err)
		}
		at = max(at+1, time.Now().UnixMilli())
		s, err := sign.SignMessage(sign.PurposeServiceKeys, &signv1.ServiceKeys{Version: 1, NetworkId: e.net.NetworkID,
			IdentityId: identity, DeviceId: a.id, NebulaPubkey: pub, TimeMs: at}, a.signer)
		if err != nil {
			t.Fatal(err)
		}
		return pub, s
	}
	record := func(by, of *agent) error {
		_, s := keys(of)
		_, err := by.client.RecordServiceKeys(ctx, connect.NewRequest(&apiv1.RecordServiceKeysRequest{Keys: s}))
		return err
	}
	if err := record(laptop, web); err == nil {
		t.Error("a device records the keys of another device")
	}
	if err := record(laptop, laptop); err == nil {
		t.Error("a device that is not the host records keys")
	}
	renew := func(a *agent) (cert.Certificate, []byte, error) {
		r, err := a.client.RenewService(ctx, connect.NewRequest(&apiv1.RenewServiceRequest{IdentityId: identity}))
		if err != nil {
			return nil, nil, err
		}
		c := parseCert(t, r.Msg.GetCert())
		h, err := c.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		fp, _ := hex.DecodeString(h)
		return c, fp, nil
	}
	if _, _, err := renew(web); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a certificate without a key: %v", err)
	}
	pub, s := keys(web)
	if _, err := web.client.RecordServiceKeys(ctx, connect.NewRequest(&apiv1.RecordServiceKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	if _, _, err := renew(laptop); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a device that is not the host gets the certificate: %v", err)
	}
	c, replicated, err := renew(web)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != "gitlab.web1.home.internal" || !slices.Equal(c.Groups(), []string{"mg:device-service", "share-git"}) ||
		!bytes.Equal(c.PublicKey(), pub) || len(c.UnsafeNetworks()) != 0 {
		t.Errorf("certificate: %s %v %v", c.Name(), c.Groups(), c.UnsafeNetworks())
	}
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ss := snap.bundles[web.id].GetServices(); len(ss) != 1 || ss[0].GetIdentityId() != identity ||
		ss[0].GetName() != "gitlab" || !slices.Equal(ss[0].GetPorts(), []uint32{443}) ||
		!bytes.Equal(ss[0].GetNebulaPubkey(), pub) || len(ss[0].GetNebulaConfig()) == 0 || ss[0].GetIp4() == "" {
		t.Errorf("the services in the bundle of the host: %v", ss)
	}
	if _, ok := snap.bundles[identity]; ok {
		t.Error("a bundle for the service identity")
	}
	if ss := snap.bundles[laptop.id].GetServices(); len(ss) != 0 {
		t.Errorf("services in the bundle of another device: %v", ss)
	}
	if _, err := e.srv.replicate(ctx, e.srv.issueLog()); err != nil {
		t.Fatal(err)
	}
	var subject string
	var anomalies int
	if err := e.state.QueryRow(`SELECT subject_id, (SELECT count(*) FROM issue_anomalies WHERE fingerprint = ?1)
		FROM issued_certs WHERE fingerprint = ?1`, replicated).Scan(&subject, &anomalies); err != nil || subject != identity || anomalies != 0 {
		t.Errorf("the issue log: subject %q, %d anomalies (%v)", subject, anomalies, err)
	}
	_, local, err := renew(web) // only in the local issue log of this node
	if err != nil {
		t.Fatal(err)
	}
	blocked := func(fp []byte) bool {
		t.Helper()
		bl, err := e.srv.blocklist(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(bl, func(b []byte) bool { return bytes.Equal(b, fp) })
	}
	if blocked(replicated) || blocked(local) {
		t.Error("certificates of the current key are blocked")
	}
	if err := record(web, web); err != nil {
		t.Fatal(err)
	}
	_, fresh, err := renew(web)
	if err != nil {
		t.Fatal(err)
	}
	if !blocked(replicated) || !blocked(local) || blocked(fresh) {
		t.Errorf("the blocklist after a new key: old %v and %v, new %v", blocked(replicated), blocked(local),
			blocked(fresh))
	}
	// S-441 (SR-2026-12-19): the certificates of the identities of a revoked host are blocked (the identity is not
	// removed; a revocation does not come back).
	if _, err := e.state.Exec(`UPDATE devices SET state = 'revoked' WHERE id = ?`, web.id); err != nil {
		t.Fatal(err)
	}
	if !blocked(fresh) {
		t.Error("the certificate of a service of a revoked host is not blocked")
	}
	if _, err := e.state.Exec(`UPDATE devices SET state = 'active' WHERE id = ?`, web.id); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.RemoveService{Id: svc})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if !blocked(fresh) {
		t.Error("the certificate of a removed service is not blocked")
	}
	if _, _, err := renew(web); err == nil {
		t.Error("a certificate of a removed service")
	}
}

// TestRequestService (plan 61 §4.3): a device of a profile publishes and removes a service of its own inside the offer
// of its profile, with a request that its device key signs. The answer names the service and its state; a request with
// the ID of another device, and a request of a device without an offer, are refused. Each request is in the audit.
func TestRequestService(t *testing.T) {
	e, laptop, web, _ := serviceEnv(t)
	ctx := context.Background()
	var prf, share string
	if err := e.state.QueryRow(`SELECT owner_profile_id, (SELECT id FROM groups WHERE name = 'share-git') FROM devices
		WHERE id = ?`, web.id).Scan(&prf, &share); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share}, Max: 2, Approval: "none", ZoneNames: []string{"wiki"}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	var at int64
	request := func(by *agent, r *signv1.DeviceServiceRequest) (*apiv1.RequestServiceResponse, error) {
		t.Helper()
		at = max(at+1, time.Now().UnixMilli())
		r.Version, r.NetworkId, r.TimeMs = 1, e.net.NetworkID, at
		s, err := sign.SignMessage(sign.PurposeServiceRequest, r, by.signer)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := by.client.RequestService(ctx, connect.NewRequest(&apiv1.RequestServiceRequest{Request: s}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	wiki := func(id string) *signv1.DeviceServiceRequest {
		return &signv1.DeviceServiceRequest{DeviceId: id, Name: "wiki", Ports: []uint32{443},
			Groups: []string{"share-git"}, ZoneNames: []string{"wiki"}}
	}
	if _, err := request(laptop, wiki(web.id)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a request with the ID of another device: %v", err)
	}
	// The gate in the mode profiles refuses the devices of users (plan 61 §4.2).
	if _, err := request(laptop, wiki(laptop.id)); err == nil || !strings.Contains(err.Error(), "devices of users are off") {
		t.Errorf("a request of a device of a user: %v", err)
	}
	got, err := request(web, wiki(web.id))
	if err != nil {
		t.Fatal(err)
	}
	var id, state string
	if err := e.state.QueryRow(`SELECT id, state FROM services WHERE source = 'device' AND name = 'wiki'`).Scan(&id,
		&state); err != nil || got.GetServiceId() != id || got.GetState() != "active" || state != "active" {
		t.Errorf("the answer %v, the state %s %s (%v)", got, id, state, err)
	}
	got, err = request(web, &signv1.DeviceServiceRequest{DeviceId: web.id, Name: "wiki", Remove: true})
	if err != nil || got.GetState() != "removed" {
		t.Errorf("the removal: %v %v", got, err)
	}
	if n := strings.Count(strings.Join(e.auditActions(), " "), auditServiceRequest); n != 2 {
		t.Errorf("%d audit events of a request, want 2: %v", n, e.auditActions())
	}
}

// TestListDeviceServices (plan 61 §9): a read role sees the gate, the services with their groups, names and
// identities (the address, the key, the capability of the host, and whether the identity runs), and the offers; a
// removed service only on request. A user without a read role is refused.
func TestListDeviceServices(t *testing.T) {
	e, laptop, web, svc := serviceEnv(t)
	ctx := context.Background()
	var user, prf, share string
	if err := e.state.QueryRow(`SELECT (SELECT owner_user_id FROM devices WHERE id = ?1),
		(SELECT owner_profile_id FROM devices WHERE id = ?2), (SELECT id FROM groups WHERE name = 'share-git')`,
		laptop.id, web.id).Scan(&user, &prf, &share); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
		Groups: []string{share}, Max: 2, Approval: "admin", ZoneNames: []string{"web*", "wiki"}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list := func(removed bool) *apiv1.ListDeviceServicesResponse {
		t.Helper()
		r, err := (&adminService{e.srv}).ListDeviceServices(sctx,
			connect.NewRequest(&apiv1.ListDeviceServicesRequest{Removed: removed}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	v := list(false)
	if v.GetMode() != fsm.ServicesProfiles || len(v.GetServices()) != 1 || len(v.GetOffers()) != 1 {
		t.Fatalf("the view: %v", v)
	}
	s := v.GetServices()[0]
	if s.GetId() != svc || s.GetName() != "gitlab" || s.GetSource() != "admin" || s.GetState() != "active" ||
		!slices.Equal(s.GetPorts(), []uint32{443}) || !slices.Equal(s.GetGroups(), []string{"share-git"}) ||
		!slices.Equal(s.GetGroupIds(), []string{share}) || !slices.Equal(s.GetZoneNames(), []string{"git"}) ||
		len(s.GetIdentities()) != 1 {
		t.Fatalf("the service: %v", s)
	}
	if i := s.GetIdentities()[0]; i.GetHostId() != web.id || i.GetHostName() != "web1" ||
		i.GetName() != "gitlab.web1.home.internal" || i.GetIp4() == "" || i.GetKey() || !i.GetRuns() ||
		!i.GetCapable() || i.GetHostState() != "active" {
		t.Errorf("the identity: %v", i)
	}
	if o := v.GetOffers()[0]; o.GetTargetKind() != "profile" || o.GetTargetName() != "web" ||
		!slices.Equal(o.GetGroups(), []string{"share-git"}) || o.GetMax() != 2 || o.GetApproval() != "admin" ||
		!slices.Equal(o.GetZoneNames(), []string{"web*", "wiki"}) {
		t.Errorf("the offer: %v", o)
	}
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceServices{Mode: fsm.ServicesOff})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if i := list(false).GetServices()[0].GetIdentities()[0]; i.GetRuns() {
		t.Error("an identity runs with the gate off")
	}
	if res := e.changeSet(laptop, op(&raftv1.RemoveService{Id: svc})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if n := len(list(false).GetServices()); n != 0 {
		t.Errorf("%d services after the removal", n)
	}
	if r := list(true).GetServices(); len(r) != 1 || r[0].GetState() != "removed" {
		t.Errorf("the removed services: %v", r)
	}
	other := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: "usr_other",
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	if _, err := (&adminService{e.srv}).ListDeviceServices(other,
		connect.NewRequest(&apiv1.ListDeviceServicesRequest{})); err == nil {
		t.Error("a user without a read role")
	}
}

// TestServiceCertKeyRecordBetweenReads: a key record that the Raft log applies while the node issues the certificate
// of a service identity. The certificate of the new key is never older than the record of that key: else the blocklist
// has the new certificate, and the proxy of the service can not reach any host (the check of 2026-12-19, the VM test
// device-services).
func TestServiceCertKeyRecordBetweenReads(t *testing.T) {
	e, _, web, svc := serviceEnv(t)
	ctx := context.Background()
	var identity string
	if err := e.state.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, svc).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.SignMessage(sign.PurposeServiceKeys, &signv1.ServiceKeys{Version: 1, NetworkId: e.net.NetworkID,
		IdentityId: identity, DeviceId: web.id, NebulaPubkey: pub, TimeMs: time.Now().UnixMilli()}, web.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := web.client.RecordServiceKeys(ctx, connect.NewRequest(&apiv1.RecordServiceKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	next, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	nextMs := (time.Now().UnixMilli()/1000 + 3) * 1000 // the record of the next key, as RecordServiceKeys sets it
	testHookKeyRead = func() {
		testHookKeyRead = nil
		if _, err := e.state.Exec(`UPDATE service_identities SET nebula_pubkey = ?, nebula_key_ms = ? WHERE id = ?`,
			next, nextMs, identity); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { testHookKeyRead = nil })
	r, err := web.client.RenewService(ctx, connect.NewRequest(&apiv1.RenewServiceRequest{IdentityId: identity}))
	if connect.CodeOf(err) == connect.CodeUnavailable {
		return // the node saw the change: the agent asks again
	} else if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, r.Msg.GetCert())
	if issued := c.NotBefore().Add(pki.ClockTolerance).UnixMilli(); bytes.Equal(c.PublicKey(), next) && issued < nextMs {
		t.Errorf("the certificate of the new key is issued at %d, before the record of the key at %d: it is blocked",
			issued, nextMs)
	}
}

// signerClockCA is the CA of the signer process (S-09, ADR-0057): it issues with its own clock and ignores the time of
// the request.
type signerClockCA struct{ pki.Issuer }

func (c signerClockCA) Issue(req pki.HostCertRequest, _ time.Time) (cert.Certificate, error) {
	return c.Issuer.Issue(req, time.Now())
}

// TestServiceCertSignerClockKeyRecord: the record of a key has the next whole second (the FSM rounds up), and the
// agent asks for the certificate in the same second. The signer issues with its own clock, not with the time of the
// request: the certificate must still not be older than the record, else oldServiceCerts blocks it at once, and the
// proxy of the service loses its tunnels (the VM test device-services, about 1 of 6 runs).
func TestServiceCertSignerClockKeyRecord(t *testing.T) {
	e, _, web, svc := serviceEnv(t)
	ctx := context.Background()
	e.srv.SetCAs(signerClockCA{e.srv.cfg.CA}, nil)
	var identity string
	if err := e.state.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, svc).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.SignMessage(sign.PurposeServiceKeys, &signv1.ServiceKeys{Version: 1, NetworkId: e.net.NetworkID,
		IdentityId: identity, DeviceId: web.id, NebulaPubkey: pub, TimeMs: time.Now().UnixMilli()}, web.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := web.client.RecordServiceKeys(ctx, connect.NewRequest(&apiv1.RecordServiceKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	// The record as the FSM writes it when the agent asks in the same second: the next whole second.
	keyMs := (time.Now().UnixMilli()/1000 + 1) * 1000
	if _, err := e.state.Exec(`UPDATE service_identities SET nebula_key_ms = ? WHERE id = ?`, keyMs,
		identity); err != nil {
		t.Fatal(err)
	}
	r, err := web.client.RenewService(ctx, connect.NewRequest(&apiv1.RenewServiceRequest{IdentityId: identity}))
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, r.Msg.GetCert())
	if issued := c.NotBefore().Add(pki.ClockTolerance).UnixMilli(); issued < keyMs {
		t.Errorf("the certificate is issued at %d, before the record of its key at %d", issued, keyMs)
	}
	old, err := e.srv.oldServiceCerts(ctx, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if fp, _ := c.Fingerprint(); len(old) != 0 {
		t.Errorf("the new certificate %s is blocked: %x", fp, old)
	}
}
