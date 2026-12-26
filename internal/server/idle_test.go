package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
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
	// Plan 68 §4.10: the limit, its layer and the owner for the texts of the agent.
	if r.Msg.GetConfirmLimitMs() != 180*24*3600_000 || r.Msg.GetConfirmLayer() != "network" ||
		r.Msg.GetOwnerLogin() == "" {
		t.Errorf("the confirmation limit in the renewal: %v", r.Msg)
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
	e.srv.confirmLogin(ctx, "usr_other", owner.id, 0, true) // not the owner: nothing
	e.srv.confirmLogin(ctx, user, owner.id, 0, true)
	if _, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatalf("the renewal after the login of the owner: %v", err)
	}
}

// TestIdleOtherPaths (S-23, SR-2026-12-02): an idle device gets no operational certificate from the other paths that
// issue one: GetEnrollmentStatus and RotateKeys (before: only Renew had the check of ADR-0059).
func TestIdleOtherPaths(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil { // the gate of operation 74 starts the limits
		t.Fatal(err)
	}
	later := time.Now().Add(31 * 24 * time.Hour)
	e.srv.cfg.Now = func() time.Time { return later }
	ec := apiv1connect.NewEnrollServiceClient(apiclient.New([][]byte{e.net.TLSPin}, owner.signer, e.net.NodeID), e.url)
	st, err := ec.GetEnrollmentStatus(ctx, connect.NewRequest(&apiv1.GetEnrollmentStatusRequest{}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(fmt.Sprint(err), "idle") {
		t.Errorf("GetEnrollmentStatus of an idle device: %v %v", st.Msg.GetCerts(), err)
	}
	newSigner, _, _ := sign.GenerateEd25519()
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rot, err := sign.SignMessage(sign.PurposeRotate, &signv1.RotateDeviceKeys{Version: 1, DeviceId: owner.id, KeyEpoch: 1,
		NewNebulaPubkey: nk.PublicKey().Bytes(), NewSigningPubkey: newSigner.Public().Key, TimeMs: time.Now().UnixMilli()},
		owner.signer, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	r, err := owner.client.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rot}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(fmt.Sprint(err), "idle") {
		t.Errorf("RotateKeys of an idle device: %v %v", r.Msg.GetCerts(), err)
	}
	var epoch int
	if err := e.state.QueryRow(`SELECT key_epoch FROM devices WHERE id = ?`, owner.id).Scan(&epoch); err != nil || epoch != 0 {
		t.Errorf("the refused rotation changed the state: epoch %d %v", epoch, err)
	}
}

// TestIdleBridgeRenewal (S-405, SR-2026-12-18): the certificate of a bridge identity is a path that issues a
// certificate to a device: an idle host gets none, and the certificate of an identity does not start the idle time
// of its host again.
func TestIdleBridgeRenewal(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	bridge := &raftv1.PutWireGuardBridge{Id: mustID(ids.WireGuardBridge), Name: "home", DeviceId: laptop.id,
		Endpoint: "vpn.example.org:51820"}
	if res := e.changeSet(laptop, admin.Op(&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"}),
		admin.Op(bridge)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	pub, _, _ := pki.NewNebulaKey()
	s, err := sign.SignMessage(sign.PurposeWireGuardBridge, &signv1.WireGuardBridgeKeys{Version: 1,
		NetworkId: e.net.NetworkID, BridgeId: bridge.Id, DeviceId: laptop.id, NebulaPubkey: pub,
		WireguardPubkey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		TimeMs:          time.Now().UnixMilli()}, laptop.signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.client.RecordWireGuardBridgeKeys(ctx, connect.NewRequest(
		&apiv1.RecordWireGuardBridgeKeysRequest{Keys: s})); err != nil {
		t.Fatal(err)
	}
	// A certificate of the identity now: it must not count as a renewal of the host.
	if _, err := laptop.client.RenewWireGuardBridge(ctx, connect.NewRequest(
		&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.issueLog()); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(31 * 24 * time.Hour)
	e.srv.cfg.Now = func() time.Time { return later }
	_, err = laptop.client.RenewWireGuardBridge(ctx, connect.NewRequest(
		&apiv1.RenewWireGuardBridgeRequest{BridgeId: bridge.Id}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(fmt.Sprint(err), "idle") {
		t.Errorf("RenewWireGuardBridge of an idle host: %v", err)
	}
	if _, err := e.srv.replicate(ctx, e.srv.issueLog()); err != nil {
		t.Fatal(err)
	}
	_, err = laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("Renew of the idle host after a certificate of its bridge: %v", err)
	}
}

// TestIdleMetricAccessEnded (plan 68 §5, CON-16, SEC-09): an ended network access of a user device with a short limit
// has its own kind in magrathea_device_idle, not the kind user (the idle devices).
func TestIdleMetricAccessEnded(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil { // the gates start the limits
		t.Fatal(err)
	}
	shortLimit(t, e, 8*time.Hour)
	if _, err := owner.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(9 * time.Hour)
	e.srv.cfg.Now = func() time.Time { return later }
	text, err := telemetry.Text(e.reg)
	if err != nil || !strings.Contains(text, `magrathea_device_idle{kind="access-ended"} 1`) ||
		!strings.Contains(text, `magrathea_device_idle{kind="user"} 0`) {
		t.Errorf("the metric after the end of the network access: %v\n%s", err, text)
	}
}
