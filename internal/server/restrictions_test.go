package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// TestRestrictionsDisplay (plan 79 §4.10, step e): the bundle of a device has its causes (consent, a verdict with the
// text and the help of the gatekeeper) and the notice of the mode required with its deadline (the time of the verdict +
// fresh + grace); a new device in a required scope has the computed cause missing, with the exemption; the device list
// of the admins has the same list and says when the agent can not show the reason. Before the gate, the bundle is
// the same as in 0.59 (no list, the same hash).
func TestRestrictionsDisplay(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	bundle := func(id string) *apiv1.ConfigBundle {
		t.Helper()
		dropConfigCache(e)
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return snap.bundles[id]
	}
	// Before the gate: a consent cause gives no list, and the bundle does not change (the agreement of 0.59 nodes).
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, fsm.FeatureGatekeeper); err != nil {
		t.Fatal(err)
	}
	before := bundle(laptop.id)
	consentMs := time.Now().Add(-48 * time.Hour).UnixMilli()
	if _, err := e.state.Exec(`UPDATE devices SET consent_restricted_ms = ? WHERE id = ?`, consentMs, laptop.id); err != nil {
		t.Fatal(err)
	}
	if b := bundle(laptop.id); len(b.GetRestrictions()) != 0 {
		t.Errorf("before the gate: %v", b.GetRestrictions())
	}
	if _, err := e.state.Exec(`UPDATE devices SET consent_restricted_ms = NULL WHERE id = ?`, laptop.id); err != nil {
		t.Fatal(err)
	}
	if b := bundle(laptop.id); !proto.Equal(b, before) {
		t.Error("the bundle changed before the gate")
	}
	if _, err := e.state.Exec(`INSERT INTO enabled_features VALUES (?)`, fsm.FeatureGatekeeper); err != nil {
		t.Fatal(err)
	}
	if b := bundle(laptop.id); len(b.GetRestrictions()) != 0 {
		t.Errorf("a device without a cause: %v", b.GetRestrictions())
	}

	phone := e.enroll(e.makeUserToken(laptop, user, "auto"), "phone")
	gid, wonko, zaphod := mustID(ids.Group), mustID(ids.Gatekeeper), mustID(ids.Gatekeeper)
	k1, _, _ := sign.GenerateEd25519()
	k2, _, _ := sign.GenerateEd25519()
	exp := time.Now().Add(time.Hour).UnixMilli()
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gid, Name: "managed"}),
		op(&raftv1.SetDeviceGroups{DeviceId: laptop.id, GroupIds: []string{gid}}),
		op(&raftv1.SetDeviceGroups{DeviceId: phone.id, GroupIds: []string{gid}}),
		&raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{Id: wonko,
			Name: "wonko", PublicKey: k1.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group",
				ScopeId: gid, Mode: "verdict", Help: "Ask IT, room 42", ExpiresMs: exp}}}},
		&raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{Id: zaphod,
			Name: "zaphod", PublicKey: k2.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group",
				ScopeId: gid, Mode: "required", ExpiresMs: exp}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	// The causes: consent, a verdict of wonko; the last ok of zaphod is older than fresh (24 hours) at the last step: a
	// notice. The phone has no verdict of zaphod (a new device): the computed cause, held by an exemption.
	now := time.Now().UnixMilli()
	okMs := now - 25*3600_000
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE devices SET consent_restricted_ms = ? WHERE id = ?`, []any{consentMs, laptop.id}},
		{`INSERT INTO device_restrictions VALUES (?, ?, 'verdict', ?, 0, 'disk-unencrypted', 'Turn on the disk encryption.')`,
			[]any{laptop.id, wonko, now - 3600_000}},
		{`UPDATE gatekeeper_verdicts SET state = 'ok', time_ms = ? WHERE gatekeeper_id = ? AND device_id = ?`,
			[]any{okMs, zaphod, laptop.id}},
		{`UPDATE gatekeepers SET required_from_ms = ? WHERE id = ?`, []any{okMs - 3600_000, zaphod}},
		{`DELETE FROM gatekeeper_verdicts WHERE gatekeeper_id = ? AND device_id = ?`, []any{zaphod, phone.id}},
		{`UPDATE networks SET consent_step_ms = ?`, []any{now}},
		{`INSERT INTO device_exemptions VALUES (?, ?, 'usr_x', 'travel', 1)`, []any{phone.id, now + 3600_000}},
	} {
		if _, err := e.state.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	want := []*apiv1.Restriction{
		{Cause: "consent", SinceMs: consentMs},
		{Cause: "gatekeeper", Gatekeeper: "wonko", SinceMs: now - 3600_000, Reason: "disk-unencrypted",
			Text: "Turn on the disk encryption.", Help: "Ask IT, room 42"},
		{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: okMs + 24*3600_000 + 7*24*3600_000},
	}
	b := bundle(laptop.id)
	if !equalRestrictions(b.GetRestrictions(), want) {
		t.Errorf("the bundle of the laptop:\n%v\nwant:\n%v", b.GetRestrictions(), want)
	}
	if b.GetCertGroups() == nil || b.GetCertGroups()[0] != "mg:restricted" {
		t.Errorf("the groups of a restricted device: %v", b.GetCertGroups())
	}
	if got := bundle(phone.id).GetRestrictions(); !equalRestrictions(got, []*apiv1.Restriction{
		{Cause: "missing", Gatekeeper: "zaphod", Exempt: true}}) {
		t.Errorf("the bundle of the new device: %v", got)
	}

	// The device list of the admins: the same list; the agent without device/restriction-causes can not show it.
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	devices := func() map[string]*apiv1.Device {
		t.Helper()
		list, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]*apiv1.Device{}
		for _, d := range list.Msg.GetDevices() {
			out[d.GetId()] = d
		}
		return out
	}
	ds := devices()
	if d := ds[laptop.id]; !equalRestrictions(d.GetRestrictions(), want) || !d.GetRestrictionNotShown() {
		t.Errorf("the device list: %v, not shown %v", d.GetRestrictions(), d.GetRestrictionNotShown())
	}
	if d := ds[phone.id]; d.GetRestrictionNotShown() { // exempt: no effect
		t.Error("an exempt device: the reason not shown")
	}
	if _, err := e.state.Exec(`INSERT OR REPLACE INTO device_postures (device_id, network_id, node_id, reported_ms,
		custom_settings, posture, features) SELECT ?, network_id, id, 1, 0, x'', ? FROM nodes LIMIT 1`, laptop.id,
		devfeature.RestrictionCauses+"\n"+devfeature.DNSWildcard); err != nil {
		t.Fatal(err)
	}
	if d := devices()[laptop.id]; d.GetRestrictionNotShown() {
		t.Error("an agent with device/restriction-causes: the reason not shown")
	}
	// The count of the gatekeeper list: also the computed cause of the phone (S-667).
	gks, err := (&adminService{e.srv}).ListGatekeepers(sctx, connect.NewRequest(&apiv1.ListGatekeepersRequest{}))
	if err != nil || len(gks.Msg.GetGatekeepers()) != 2 || gks.Msg.GetGatekeepers()[0].GetCauses() != 1 ||
		gks.Msg.GetGatekeepers()[1].GetCauses() != 1 {
		t.Errorf("the causes of the gatekeepers: %v %v", gks, err)
	}
	// The metrics: the restricted active devices by cause (the exempt phone does not count), the brake of each
	// gatekeeper; S-689 (SR-2027-01-02): the expiry, the pause and the stop of the mode required.
	if _, err := e.state.Exec(`UPDATE gatekeepers SET braked_ms = 1, required_stopped_ms = 1, expires_ms = 4102444800500
		WHERE id = ?`, zaphod); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE gatekeepers SET paused_ms = 1 WHERE id <> ?`, zaphod); err != nil {
		t.Fatal(err)
	}
	text, err := telemetry.Text(e.reg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`magrathea_consent_restricted_devices{cause="consent"} 1`,
		`magrathea_consent_restricted_devices{cause="gatekeeper"} 1`, `magrathea_gatekeeper_braked{gatekeeper="wonko"} 0`,
		`magrathea_gatekeeper_braked{gatekeeper="zaphod"} 1`, `magrathea_gatekeeper_paused{gatekeeper="wonko"} 1`,
		`magrathea_gatekeeper_paused{gatekeeper="zaphod"} 0`, `magrathea_gatekeeper_required_stopped{gatekeeper="wonko"} 0`,
		`magrathea_gatekeeper_required_stopped{gatekeeper="zaphod"} 1`,
		`magrathea_gatekeeper_expires_timestamp_seconds{gatekeeper="zaphod"} 4.1024448005e+09`} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s in:\n%s", want, grepLines(text, "restricted_devices")+grepLines(text, "magrathea_gatekeeper_"))
		}
	}
}

func equalRestrictions(a, b []*apiv1.Restriction) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}
