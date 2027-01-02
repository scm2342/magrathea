package server

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// TestGatekeeperRestriction (plan 79 §4.4, step b): a cause of a gatekeeper restricts the device as the consent gate:
// the blocklist has its operational certificates with other groups, the renewal gives only mg:restricted (also for an
// auto-restricted device, G-06: its certificate with mg:new-device is blocked), the configuration of the server node
// accepts mg:restricted at the API port without a document (G-01). A gatekeeper key reaches only its own service.
func TestGatekeeperRestriction(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	gid := mustID(ids.Group)
	gk := mustID(ids.Gatekeeper)
	key, _, _ := sign.GenerateEd25519()
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: &raftv1.CreateGroup{
		Id: gid, Name: "managed"}}}, &raftv1.Operation{Op: &raftv1.Operation_SetDeviceGroups{SetDeviceGroups: &raftv1.SetDeviceGroups{
		DeviceId: laptop.id, GroupIds: []string{gid}}}}, &raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{
		CreateGatekeeper: &raftv1.CreateGatekeeper{Id: gk, Name: "wonko", PublicKey: key.Public().Key,
			Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: gid, Mode: "verdict",
				ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The API port of the server node accepts mg:restricted (no document in the network).
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if fw := string(snap.bundles[e.net.NodeID].GetNebulaConfig()); !strings.Contains(fw, "mg:restricted") {
		t.Errorf("the configuration of the server node does not accept mg:restricted:\n%s", fw)
	}
	// A gatekeeper key reaches no procedure outside its service.
	if m, err := e.srv.lookupMachine(ctx, key.Public().ID()); err != nil || m.kind != machine.Gatekeeper || m.id != gk {
		t.Fatalf("the gatekeeper key: %+v %v", m, err)
	}
	for proc, msg := range map[string]proto.Message{
		apiv1connect.AgentServiceGetManifestsProcedure: &apiv1.GetManifestsRequest{},
		apiv1connect.ConfigServiceExportProcedure:      &apiv1.ExportRequest{},
	} {
		body, _ := proto.Marshal(msg)
		header, err := sign.SignRequest(key, http.MethodPost, proc, e.net.NodeID, "", body, time.Now(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if code := e.post(proc, msg, header); code != http.StatusForbidden {
			t.Errorf("a gatekeeper calls %s: %d", proc, code)
		}
	}

	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.issueLog()); err != nil {
		t.Fatal(err)
	}
	full, err := column(ctx, e.state, `SELECT hex(fingerprint) FROM issued_certs WHERE device_id = ? AND kind = 'operational'`,
		laptop.id)
	if err != nil || len(full) == 0 {
		t.Fatalf("operational certificates: %v %v", full, err)
	}
	// The cause (the verdicts come with the command of the gatekeeper) and the auto-restriction.
	if _, err := e.state.Exec(`INSERT INTO device_restrictions VALUES (?, ?, 'verdict', 1, 0, 'no-agent', '')`, laptop.id,
		gk); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE devices SET restricted_until_ms = ? WHERE id = ?`, time.Now().Add(time.Hour).UnixMilli(),
		laptop.id); err != nil {
		t.Fatal(err)
	}
	blocked := func() []string {
		bl, err := e.srv.blocklist(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, fp := range bl {
			out = append(out, strings.ToUpper(hex.EncodeToString(fp)))
		}
		return out
	}
	for _, fp := range full {
		if !slices.Contains(blocked(), fp) {
			t.Errorf("the certificate %s with all groups of a restricted device is not on the blocklist", fp)
		}
	}
	// A certificate with only mg:new-device is blocked too.
	for _, q := range []string{`DELETE FROM issued_cert_groups WHERE fingerprint IN (SELECT fingerprint FROM issued_certs
		WHERE device_id = ? AND kind = 'operational')`, `INSERT INTO issued_cert_groups SELECT fingerprint, 'mg:new-device'
		FROM issued_certs WHERE device_id = ? AND kind = 'operational'`} {
		if _, err := e.state.Exec(q, laptop.id); err != nil {
			t.Fatal(err)
		}
	}
	for _, fp := range full {
		if !slices.Contains(blocked(), fp) {
			t.Errorf("the certificate %s with mg:new-device of a restricted device is not on the blocklist", fp)
		}
	}
	r, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(r.Msg.GetCerts().GetOperationalCert())
	if err != nil || !slices.Equal(c.Groups(), []string{"mg:restricted"}) {
		t.Fatalf("the certificate of a device with a gatekeeper cause: %v %v", c, err)
	}
	fp, _ := c.Fingerprint()
	if slices.Contains(blocked(), strings.ToUpper(fp)) {
		t.Error("the certificate with only mg:restricted is on the blocklist")
	}
}

// gkClient is a client of the GatekeeperService with signed requests of the key.
func (e *env) gkClient(key sign.Signer) apiv1connect.GatekeeperServiceClient {
	return apiv1connect.NewGatekeeperServiceClient(apiclient.New([][]byte{e.net.TLSPin}, key, e.net.NodeID), e.url)
}

// signedBatch is the batch, signed by key.
func signedBatch(t *testing.T, key sign.Signer, b *signv1.GatekeeperVerdictBatch) *apiv1.SetVerdictsRequest {
	t.Helper()
	s, err := sign.SignMessage(sign.PurposeGatekeeperVerdict, b, key)
	if err != nil {
		t.Fatal(err)
	}
	return &apiv1.SetVerdictsRequest{Batch: s}
}

// TestGatekeeperAPI (plan 79 §4.3, R-5, R-6): the verdicts through the real entry point with a signed request of the
// gatekeeper key: the result of each entry from the state, the cause of a device of the scope, a refused batch (a
// repeated time with the time of the state, a false signature, the batch of another gatekeeper), the other procedures
// of the gatekeeper, a device and a proposer are refused, a paused and a revoked gatekeeper, the rate limit.
func TestGatekeeperAPI(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	desk := e.enroll(e.makeUserToken(laptop, owner, "auto"), "desk")
	gid, gk := mustID(ids.Group), mustID(ids.Gatekeeper)
	key, _, _ := sign.GenerateEd25519()
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gid, Name: "managed"}),
		op(&raftv1.SetDeviceGroups{DeviceId: desk.id, GroupIds: []string{gid}}),
		&raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{Id: gk,
			Name: "wonko", PublicKey: key.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: gid,
				Mode: "verdict", Help: "https://help.example.com", ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c := e.gkClient(key)
	info, err := c.GetGatekeeper(ctx, connect.NewRequest(&apiv1.GetGatekeeperRequest{}))
	if err != nil || info.Msg.GetName() != "wonko" || info.Msg.GetScopeName() != "managed" || info.Msg.GetLastTimeMs() != 0 ||
		info.Msg.GetStateTimeMs() == 0 {
		t.Fatalf("GetGatekeeper: %v %v", info, err)
	}
	batch := func(ms int64, list ...*signv1.GatekeeperVerdict) *signv1.GatekeeperVerdictBatch {
		return &signv1.GatekeeperVerdictBatch{Version: 1, NetworkId: e.net.NetworkID, GatekeeperId: gk, TimeMs: ms,
			Verdicts: list}
	}
	restrict := func(dev string) *signv1.GatekeeperVerdict {
		return &signv1.GatekeeperVerdict{DeviceId: dev, State: "restrict", Reason: "no-agent", Text: "The agent is missing."}
	}
	t1 := time.Now().UnixMilli()
	r, err := c.SetVerdicts(ctx, connect.NewRequest(signedBatch(t, key, batch(t1, restrict(desk.id), restrict(e.net.NodeID),
		restrict(laptop.id), restrict(mustID(ids.Device)), &signv1.GatekeeperVerdict{DeviceId: mustID(ids.Device), State: "block"}))))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range r.Msg.GetResults() {
		got = append(got, x.GetResult())
	}
	if want := []string{"applied", "unknown-device", "outside-scope", "unknown-device", "invalid-state"}; !slices.Equal(got, want) {
		t.Errorf("the results %v, want %v", got, want)
	}
	// Plan 79 §4.10: the metric of the entries by gatekeeper and result.
	if text, err := telemetry.Text(e.reg); err != nil || !strings.Contains(text,
		`magrathea_gatekeeper_verdicts_total{gatekeeper="wonko",result="unknown-device"} 2`) || !strings.Contains(text,
		`magrathea_gatekeeper_verdicts_total{gatekeeper="wonko",result="applied"} 1`) {
		t.Errorf("the metric of the verdicts (%v):\n%s", err, grepLines(text, "magrathea_gatekeeper_verdicts_total"))
	}
	restricted := func(dev string) bool {
		var on bool
		_ = e.state.QueryRow(`SELECT EXISTS (SELECT 1 FROM restricted_devices WHERE device_id = ?)`, dev).Scan(&on)
		return on
	}
	if !restricted(desk.id) || restricted(laptop.id) {
		t.Fatal("the cause of the device of the scope")
	}
	var actor, details string
	if err := e.state.QueryRow(`SELECT actor, details FROM audit_events WHERE action = 'gatekeeper.restricted' AND target = ?`,
		desk.id).Scan(&actor, &details); err != nil || actor != gk || !strings.Contains(details, `"kind":"gatekeeper"`) {
		t.Errorf("the audit line of the state machine: %q %q %v", actor, details, err)
	}
	// A repeated time: refused as a whole, with the time of the state.
	_, err = c.SetVerdicts(ctx, connect.NewRequest(signedBatch(t, key, batch(t1, &signv1.GatekeeperVerdict{DeviceId: desk.id,
		State: "ok"}))))
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeFailedPrecondition || ce.Meta().Get(machine.StateTimeHeader) == "" ||
		!strings.Contains(ce.Message(), "the time of the state") {
		t.Fatalf("a repeated time: %v", err)
	}
	// A false signature, the batch of another gatekeeper: refused by the server.
	other, _, _ := sign.GenerateEd25519()
	if _, err := c.SetVerdicts(ctx, connect.NewRequest(signedBatch(t, other, batch(t1+1, restrict(desk.id))))); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a false signature: %v", err)
	}
	b := batch(t1+1, restrict(desk.id))
	b.GatekeeperId = mustID(ids.Gatekeeper)
	if _, err := c.SetVerdicts(ctx, connect.NewRequest(signedBatch(t, key, b))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("the batch of another gatekeeper: %v", err)
	}
	if _, err := c.SetVerdicts(ctx, connect.NewRequest(signedBatch(t, key, batch(t1+1)))); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("an empty batch: %v", err)
	}
	// S-689 (SR-2027-01-02): each refused batch counts, by the reason.
	text, err := telemetry.Text(e.reg)
	for _, reason := range []string{"time", "signature", "gatekeeper", "form"} {
		if want := `magrathea_gatekeeper_batches_refused_total{gatekeeper="wonko",reason="` + reason + `"} 1`; err != nil ||
			!strings.Contains(text, want) {
			t.Errorf("no %s (%v) in:\n%s", want, err, grepLines(text, "batches_refused"))
		}
	}
	// The reads of the gatekeeper.
	lv, err := c.ListVerdicts(ctx, connect.NewRequest(&apiv1.ListVerdictsRequest{}))
	if err != nil || len(lv.Msg.GetVerdicts()) != 2 {
		t.Fatalf("ListVerdicts: %v %v", lv, err)
	}
	for _, v := range lv.Msg.GetVerdicts() {
		if (v.GetDeviceId() == desk.id) != v.GetCause() || v.GetTimeMs() != t1 {
			t.Errorf("a verdict: %v", v)
		}
	}
	sc, err := c.ListScope(ctx, connect.NewRequest(&apiv1.ListScopeRequest{}))
	if err != nil || len(sc.Msg.GetDevices()) != 1 || sc.Msg.GetDevices()[0].GetDeviceId() != desk.id ||
		sc.Msg.GetDevices()[0].GetKeyId() != desk.signer.Public().ID().String() || !sc.Msg.GetDevices()[0].GetRestricted() {
		t.Fatalf("ListScope: %v %v", sc, err)
	}
	// S-677: restricted is only the cause of this gatekeeper, not the cause of the documents or of another gatekeeper.
	second := mustID(ids.Gatekeeper)
	secondKey, _, _ := sign.GenerateEd25519()
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{
		Id: second, Name: "second", PublicKey: secondKey.Public().Key,
		Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: gid, Mode: "verdict",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.state.Exec(`UPDATE devices SET consent_restricted_ms = 1 WHERE id = ?`, desk.id); err != nil {
		t.Fatal(err)
	}
	sc, err = e.gkClient(secondKey).ListScope(ctx, connect.NewRequest(&apiv1.ListScopeRequest{}))
	if err != nil || len(sc.Msg.GetDevices()) != 1 || sc.Msg.GetDevices()[0].GetRestricted() {
		t.Errorf("ListScope of another gatekeeper shows the causes of others: %v %v", sc, err)
	}
	if _, err := e.state.Exec(`UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, desk.id); err != nil {
		t.Fatal(err)
	}
	ch, err := c.GetChain(ctx, connect.NewRequest(&apiv1.GetChainRequest{}))
	if err != nil || len(ch.Msg.GetChain().GetManifests()) == 0 {
		t.Fatalf("GetChain: %v %v", ch, err)
	}
	// ok gives the groups back.
	if _, err := c.SetVerdicts(ctx, connect.NewRequest(signedBatch(t, key, batch(t1+1, &signv1.GatekeeperVerdict{
		DeviceId: desk.id, State: "ok"})))); err != nil || restricted(desk.id) {
		t.Fatalf("ok: %v", err)
	}
	// A device and a proposer can not call the service.
	if _, err := e.gkClient(laptop.signer).ListScope(ctx, connect.NewRequest(&apiv1.ListScopeRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a device calls ListScope: %v", err)
	}
	prpKey, _, _ := sign.GenerateEd25519()
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateProposer{CreateProposer: &raftv1.CreateProposer{
		Id: mustID(ids.Proposer), Name: "ci", PublicKey: prpKey.Public().Key, Types: []string{"groups"},
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.gkClient(prpKey).SetVerdicts(ctx, connect.NewRequest(signedBatch(t, prpKey, batch(t1+2, restrict(desk.id))))); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a proposer calls SetVerdicts: %v", err)
	}
	// A paused gatekeeper records a restrict; a revoked gatekeeper is refused.
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_PauseGatekeeper{PauseGatekeeper: &raftv1.PauseGatekeeper{
		GatekeeperId: gk}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	r, err = c.SetVerdicts(ctx, connect.NewRequest(signedBatch(t, key, batch(t1+3, restrict(desk.id)))))
	if err != nil || r.Msg.GetResults()[0].GetResult() != "recorded" || restricted(desk.id) {
		t.Fatalf("a paused gatekeeper: %v %v", r, err)
	}
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_RevokeGatekeeper{RevokeGatekeeper: &raftv1.RevokeGatekeeper{
		GatekeeperId: gk}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := c.GetGatekeeper(ctx, connect.NewRequest(&apiv1.GetGatekeeperRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("a revoked gatekeeper: %v", err)
	}
}

// TestGatekeeperRateLimit (plan 79 §4.13): 120 calls in one hour, of which 60 SetVerdicts, for each gatekeeper.
func TestGatekeeperRateLimit(t *testing.T) {
	now := time.Now()
	for i := range 60 {
		if gatekeeperSets.Allow("gtk_limit", now) != 0 {
			t.Fatalf("SetVerdicts %d refused", i)
		}
	}
	if gatekeeperSets.Allow("gtk_limit", now) == 0 {
		t.Error("the 61st SetVerdicts in a minute")
	}
	for i := range 120 {
		if gatekeeperCalls.Allow("gtk_limit", now) != 0 {
			t.Fatalf("call %d refused", i)
		}
	}
	if gatekeeperCalls.Allow("gtk_limit", now) == 0 || gatekeeperCalls.Allow("gtk_other", now) != 0 {
		t.Error("the 121st call, or the bucket of another gatekeeper")
	}
}

// laterBatch is a Raft that runs hook one time after the apply of a batch of verdicts: a later batch of the same
// gatekeeper between the apply and the read of the results.
type laterBatch struct {
	Raft
	hook func()
}

func (r *laterBatch) Apply(ctx context.Context, entry []byte) (fsm.Result, error) {
	res, err := r.Raft.Apply(ctx, entry)
	env := &raftv1.Envelope{}
	if h := r.hook; h != nil && err == nil && proto.Unmarshal(entry, env) == nil &&
		env.GetType() == raftv1.CommandType_COMMAND_TYPE_GATEKEEPER_VERDICTS {
		r.hook = nil
		h()
	}
	return res, err
}

// TestGatekeeperSupersededResult (a finding of plan 79 step c): a later batch of the same gatekeeper replaces the row of
// a device between the apply and the read of the result. The answer says superseded, not unknown-device: the verdict
// was applied, and a newer verdict of the device is in the state.
func TestGatekeeperSupersededResult(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	desk := e.enroll(e.makeUserToken(laptop, owner, "auto"), "desk")
	gid, gk := mustID(ids.Group), mustID(ids.Gatekeeper)
	key, _, _ := sign.GenerateEd25519()
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gid, Name: "managed"}),
		op(&raftv1.SetDeviceGroups{DeviceId: desk.id, GroupIds: []string{gid}}),
		&raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{Id: gk,
			Name: "wonko", PublicKey: key.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: gid,
				Mode: "verdict", ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c := e.gkClient(key)
	batch := func(ms int64, state string) *apiv1.SetVerdictsRequest {
		return signedBatch(t, key, &signv1.GatekeeperVerdictBatch{Version: 1, NetworkId: e.net.NetworkID, GatekeeperId: gk,
			TimeMs: ms, Verdicts: []*signv1.GatekeeperVerdict{{DeviceId: desk.id, State: state, Reason: "no-agent"}}})
	}
	t1 := time.Now().UnixMilli()
	wrap := &laterBatch{Raft: e.srv.cfg.Raft}
	wrap.hook = func() {
		if r, err := c.SetVerdicts(ctx, connect.NewRequest(batch(t1+1, "ok"))); err != nil ||
			r.Msg.GetResults()[0].GetResult() != machine.VerdictApplied {
			t.Errorf("the later batch: %v %v", r, err)
		}
	}
	e.srv.cfg.Raft = wrap
	r, err := c.SetVerdicts(ctx, connect.NewRequest(batch(t1, "restrict")))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Msg.GetResults()[0].GetResult(); got != machine.VerdictSuperseded {
		t.Errorf("the result of a replaced entry: %q, want %q", got, machine.VerdictSuperseded)
	}
}

// TestGatekeeperPresence (plan 79 §4.9): ListPresence needs the right presence of the gatekeeper and the view of the
// connected devices on; it gives the newest observation of each device of the scope, rounded down to 5 minutes.
func TestGatekeeperPresence(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	desk := e.enroll(e.makeUserToken(laptop, owner, "auto"), "desk")
	gid, gk := mustID(ids.Group), mustID(ids.Gatekeeper)
	key, _, _ := sign.GenerateEd25519()
	settings := func(presence bool) *raftv1.GatekeeperSettings {
		return &raftv1.GatekeeperSettings{ScopeKind: "group", ScopeId: gid, Mode: "verdict", Presence: presence,
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}
	}
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gid, Name: "managed"}),
		op(&raftv1.SetDeviceGroups{DeviceId: desk.id, GroupIds: []string{gid}}),
		&raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{Id: gk,
			Name: "wonko", PublicKey: key.Public().Key, Settings: settings(false)}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	c := e.gkClient(key)
	list := func() (*apiv1.ListPresenceResponse, error) {
		r, err := c.ListPresence(ctx, connect.NewRequest(&apiv1.ListPresenceRequest{}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	if _, err := list(); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "right presence") {
		t.Fatalf("without the right: %v", err)
	}
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_SetGatekeeper{SetGatekeeper: &raftv1.SetGatekeeper{
		GatekeeperId: gk, Settings: settings(true)}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := e.state.Exec(`DELETE FROM device_presence`); err != nil {
		t.Fatal(err)
	}
	r, err := list()
	if err != nil || len(r.GetDevices()) != 1 || r.GetDevices()[0].GetDeviceId() != desk.id || r.GetDevices()[0].GetSeenMs() != 0 ||
		r.GetStateTimeMs() == 0 {
		t.Fatalf("a device that no node saw: %v %v", r, err)
	}
	// The newest observation of the nodes, rounded down to 5 minutes; a device outside the scope is not in the list.
	seen := int64(1_800_000_000_000) + 4*60_000 + 123
	if _, err := e.state.Exec(`INSERT INTO device_presence (device_id, node_id, seen_ms, via) VALUES (?, ?, ?, 'tunnel'), (?, ?, ?, 'api')`, desk.id,
		e.net.NodeID, seen, laptop.id, e.net.NodeID, seen); err != nil {
		t.Fatal(err)
	}
	if r, err = list(); err != nil || len(r.GetDevices()) != 1 || r.GetDevices()[0].GetSeenMs() != 1_800_000_000_000 {
		t.Fatalf("the presence: %v %v", r, err)
	}
	// The view of the connected devices off: refused.
	if res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_SetPresence{SetPresence: &raftv1.SetPresence{}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if _, err := list(); connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "view") {
		t.Fatalf("the view off: %v", err)
	}
	// A device can not call it.
	if _, err := e.gkClient(laptop.signer).ListPresence(ctx, connect.NewRequest(&apiv1.ListPresenceRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a device calls ListPresence: %v", err)
	}
}
