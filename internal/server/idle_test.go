package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// TestIdleRenewal (release 0.28, plan 35, ADR-0059): after the gate, the renewal gives the times of the limits; after
// the idle limit (30 days for a user device) the node refuses the renewal with the reason and writes it into the audit
// log; a login of the owner on the device (confirmLogin) confirms it, and the renewal works again.
func TestIdleRenewal(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil { // the gate of operation 74 starts the limits
		t.Fatal(err)
	}
	r, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Msg.GetUserDevice() || r.Msg.GetIdleAtMs() == 0 || r.Msg.GetConfirmDueMs() == 0 {
		t.Fatalf("the times of the limits: %v", r.Msg)
	}
	// The admin list has the limits of the device (release 0.28).
	dev := &apiv1.Device{Id: owner.id, State: apiv1.DeviceState_DEVICE_STATE_ACTIVE}
	if err := e.srv.deviceIdle(ctx, dev); err != nil || dev.GetIdleLimitMs() != 30*24*3600_000 ||
		dev.GetIdleLayer() != "network" || dev.GetOwnIdleMs() != -1 || dev.GetIdleReason() != "" {
		t.Errorf("the limits in the list: %v %v", dev, err)
	}
	// 31 days later, without a renewal in between.
	later := time.Now().Add(31 * 24 * time.Hour)
	e.srv.cfg.Now = func() time.Time { return later }
	_, err = owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true, Bootstrap: true}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "idle: no renewal") ||
		!strings.Contains(err.Error(), "the owner must log in on this device") {
		t.Fatalf("the renewal of an idle device: %v", err)
	}
	// The metric of the idle devices (release 0.28).
	if text, err := telemetry.Text(e.reg); err != nil || !strings.Contains(text, `magrathea_device_idle{kind="user"} 1`) {
		t.Errorf("the metric of the idle devices: %v\n%s", err, text)
	}
	// The audit log goes to the state in batches; the local log of the node has the refusal at once.
	var n int
	if err := e.srv.cfg.Local.QueryRow(`SELECT count(*) FROM local_audit_events WHERE instr(payload, CAST('device.idle' AS BLOB)) > 0`).Scan(&n); err != nil ||
		n != 1 {
		t.Errorf("the refusal in the audit log: %d %v", n, err)
	}
	// The login of the owner confirms it.
	e.srv.confirmLogin(ctx, "usr_other", owner.id) // not the owner: nothing
	e.srv.confirmLogin(ctx, user, owner.id)
	if _, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatalf("the renewal after the login of the owner: %v", err)
	}
}
