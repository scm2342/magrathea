package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestListGatekeepers (plan 79 §4.10, step f1): the read view of the admins has the settings after the defaults, the
// state, the counts of the brake with their limits, the held entries and the exemptions; never a key. Before the
// gate it is empty and says so.
func TestListGatekeepers(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := e.state.Exec(`UPDATE users SET state = 'active'`); err != nil {
		t.Fatal(err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list := func() *apiv1.ListGatekeepersResponse {
		t.Helper()
		r, err := (&adminService{e.srv}).ListGatekeepers(sctx, connect.NewRequest(&apiv1.ListGatekeepersRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	// Before the gate (the node has not reported its features): empty.
	if l := list(); l.GetEnabled() || len(l.GetGatekeepers()) != 0 {
		t.Errorf("before the gate: %v", l)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	gid, wonko := mustID(ids.Group), mustID(ids.Gatekeeper)
	key, _, _ := sign.GenerateEd25519()
	exp := time.Now().Add(time.Hour).UnixMilli()
	if res := e.changeSet(laptop, op(&raftv1.CreateGroup{Id: gid, Name: "managed"}),
		op(&raftv1.SetDeviceGroups{DeviceId: laptop.id, GroupIds: []string{gid}}),
		&raftv1.Operation{Op: &raftv1.Operation_CreateGatekeeper{CreateGatekeeper: &raftv1.CreateGatekeeper{Id: wonko,
			Name: "wonko", PublicKey: key.Public().Key, Settings: &raftv1.GatekeeperSettings{ScopeKind: "group",
				ScopeId: gid, Mode: "verdict", BrakePercent: 2, WindowPercent: 5, Help: "Ask IT", ExpiresMs: exp}}}}); res.Rejected() {
		t.Fatal(res.Reason)
	}
	now := time.Now().UnixMilli()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO gatekeeper_restricts VALUES (?, 'dev_x', ?)`, []any{wonko, now - 60_000}},
		{`INSERT INTO gatekeeper_held VALUES (?, ?, ?, 'disk', 'Encrypt the disk.', 0)`, []any{wonko, laptop.id, now}},
		{`UPDATE gatekeepers SET braked_ms = ? WHERE id = ?`, []any{now, wonko}},
		{`UPDATE networks SET consent_step_ms = ?`, []any{now}},
		{`INSERT INTO device_exemptions VALUES (?, ?, ?, 'travel', 2)`, []any{laptop.id, now + 3600_000, user}},
	} {
		if _, err := e.state.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	l := list()
	if !l.GetEnabled() || len(l.GetGatekeepers()) != 1 {
		t.Fatalf("the list: %v", l)
	}
	g := l.GetGatekeepers()[0]
	st := g.GetSettings()
	if g.GetId() != wonko || g.GetName() != "wonko" || g.GetScopeName() != "managed" || st.GetScopeKind() != "group" ||
		st.GetMode() != "verdict" || st.GetBrakeCount() != 10 || st.GetWindowCount() != 30 || st.GetBrakePercent() != 2 ||
		st.GetWindowPercent() != 5 || st.GetFreshMs() != 24*3600_000 || st.GetHelp() != "Ask IT" || st.GetExpiresMs() != exp ||
		g.GetCreatedBy() == "" || g.GetBrakedMs() != now || g.GetKeyId() == "" {
		t.Errorf("the gatekeeper: %v", g)
	}
	if g.GetBrakeHour() != 1 || g.GetBrakeHourLimit() != 10 || g.GetBrakeWindow() != 1 || g.GetBrakeWindowLimit() != 1 ||
		g.GetNetworkWindow() != 1 || g.GetNetworkWindowLimit() != 1000 || g.GetScopeDevices() != 1 {
		t.Errorf("the brake: %v", g)
	}
	if h := g.GetHeld(); len(h) != 1 || h[0].GetDeviceName() != "laptop" || h[0].GetReason() != "disk" || h[0].GetMissing() {
		t.Errorf("the held entries: %v", h)
	}
	if x := l.GetExemptions(); len(x) != 1 || x[0].GetDeviceName() != "laptop" || !x[0].GetActive() ||
		x[0].GetRecent() != 2 || x[0].GetBy() == user || x[0].GetReason() != "travel" {
		t.Errorf("the exemptions: %v", x)
	}
	// An ended exemption stays in the list, not active.
	if _, err := e.state.Exec(`UPDATE device_exemptions SET until_ms = ?`, now); err != nil {
		t.Fatal(err)
	}
	if x := list().GetExemptions(); len(x) != 1 || x[0].GetActive() {
		t.Errorf("an ended exemption: %v", x)
	}
	// Plan 79 step g: the destinations for the repair with their names; a gone target has no name.
	for _, q := range []string{
		`INSERT INTO gatekeeper_destinations VALUES ('` + wonko + `', 'device', '` + laptop.id + `', 'tcp', '443,8443')`,
		`INSERT INTO gatekeeper_destinations VALUES ('` + wonko + `', 'device', 'dev_gone', 'udp', '53')`,
	} {
		if _, err := e.state.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	g = list().GetGatekeepers()[0]
	d, names := g.GetSettings().GetDestinations(), g.GetDestinationNames()
	if len(d) != 2 || len(names) != 2 || names[0] != "" || d[0].GetTargetId() != "dev_gone" || d[0].GetProto() != "udp" ||
		names[1] != "laptop" || d[1].GetTargetKind() != "device" || d[1].GetTargetId() != laptop.id ||
		len(d[1].GetPorts()) != 2 || d[1].GetPorts()[0] != 443 || d[1].GetPorts()[1] != 8443 {
		t.Errorf("the destinations: %v %v", d, names)
	}
}
