package agent

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"google.golang.org/protobuf/proto"
)

// accessAgent is an agent with a bundle (the settings), a bootstrap certificate of 90 days and an operational
// certificate of 8 hours that started at t0 − 7 hours (due), and a fake node.
type accessAgent struct {
	a     *Agent
	sw    *fakeSwitcher
	now   time.Time
	calls []*apiv1.RenewRequest
	reply func(req *apiv1.RenewRequest) (*apiv1.RenewResponse, error)
	ca    *pki.CA
	pub   []byte // the Nebula key of the device: each certificate of issue is for it
}

func newAccessAgent(t *testing.T, settings ...*apiv1.Setting) *accessAgent {
	t.Helper()
	x := &accessAgent{now: time.Unix(1_800_000_000, 0), sw: &fakeSwitcher{}}
	dir := t.TempDir()
	x.a = New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		Switcher: x.sw, Now: func() time.Time { return x.now }})
	x.a.state = &State{DeviceID: "dev_1", DeviceName: "laptop", UserDevice: true,
		ConfirmLimitMs: (8 * time.Hour).Milliseconds(), ConfirmDueMs: x.now.Add(time.Hour).UnixMilli()}
	x.a.nebula = downNebula{}
	x.a.lastReportFn = func(context.Context) {}
	ca, err := pki.NewCA("ca", 365*24*time.Hour, x.now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	x.ca = ca
	x.pub, _, _ = pki.NewNebulaKey()
	x.a.chain = chainOf(t, ca)
	raw, _ := proto.Marshal(&apiv1.ConfigBundle{NebulaConfig: []byte("lighthouse:\n  interval: 60\n"), Settings: settings})
	if _, err := x.a.gens.Write(map[string][]byte{"bundle.pb": raw,
		"bootstrap.crt":   x.issue(t, x.now.Add(-time.Hour), 90*24*time.Hour),
		"operational.crt": x.issue(t, x.now.Add(-7*time.Hour), 8*time.Hour)}); err != nil {
		t.Fatal(err)
	}
	x.a.renewRPC = func(_ context.Context, _ *client, req *apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
		x.calls = append(x.calls, req)
		if x.reply == nil {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("no reply"))
		}
		return x.reply(req)
	}
	return x
}

func (x *accessAgent) issue(t *testing.T, from time.Time, life time.Duration) []byte {
	t.Helper()
	c, err := x.ca.Issue(pki.HostCertRequest{Name: "laptop", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")},
		PublicKey: x.pub, Lifetime: life}, from)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := c.MarshalPEM()
	return p
}

// refuse is the answer of a node after the end of the network access.
func refuse(*apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
	return nil, connect.NewError(connect.CodeFailedPrecondition,
		errors.New("confirmation due: no confirmation for 8 hours; the owner must log in on this device"))
}

// TestAccessRefusalRetry (plan 68 §4.6, SEC-08, USE-06): after a refusal by the limits the agent keeps the reason and
// its time and asks again at most each 10 minutes; RenewNow (after a login) asks at once, also for a certificate that
// is not due; a renewal clears the refusal and keeps the limit, its layer and the owner.
func TestAccessRefusalRetry(t *testing.T) {
	x := newAccessAgent(t)
	x.reply = refuse
	ctx := context.Background()
	if err := x.a.renew(ctx, nil); connect.CodeOf(err) != connect.CodeFailedPrecondition || len(x.calls) != 1 {
		t.Fatalf("the first renewal: %v, %d calls", err, len(x.calls))
	}
	st := x.a.Status()
	if st.GetRefusedReason() != "confirmation-due" || st.GetRefusedMs() != x.now.UnixMilli() ||
		st.GetRenewalRefused() == "" || st.GetConfirmLimitMs() != (8*time.Hour).Milliseconds() {
		t.Fatalf("the status after the refusal: %v", st)
	}
	x.now = x.now.Add(5 * time.Minute)
	if err := x.a.renew(ctx, nil); err != nil || len(x.calls) != 1 {
		t.Fatalf("5 minutes after the refusal: %v, %d calls", err, len(x.calls))
	}
	x.now = x.now.Add(6 * time.Minute)
	if _ = x.a.renew(ctx, nil); len(x.calls) != 2 {
		t.Fatalf("11 minutes after the refusal: %d calls", len(x.calls))
	}
	// A login: RenewNow asks at once.
	x.now = x.now.Add(time.Minute)
	op := x.issue(t, x.now, 8*time.Hour)
	x.reply = func(*apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
		return &apiv1.RenewResponse{Certs: &apiv1.CertBundle{OperationalCert: op}, State: apiv1.DeviceState_DEVICE_STATE_ACTIVE,
			ConfirmDueMs: x.now.Add(8 * time.Hour).UnixMilli(), UserDevice: true, ConfirmLimitMs: (8 * time.Hour).Milliseconds(),
			ConfirmLayer: "group:contractors", OwnerLogin: "alice"}, nil
	}
	if _, err := (&localService{x.a}).RenewNow(self(), connect.NewRequest(&localv1.RenewNowRequest{})); err != nil {
		t.Fatal(err)
	}
	if !x.a.renewWoken.Load() {
		t.Error("RenewNow did not wake the loop")
	}
	if err := x.a.renew(ctx, nil); err != nil || len(x.calls) != 3 || !x.calls[2].GetOperational() {
		t.Fatalf("after RenewNow: %v, %d calls", err, len(x.calls))
	}
	st = x.a.Status()
	if st.GetRenewalRefused() != "" || st.GetRefusedReason() != "" || st.GetRefusedMs() != 0 ||
		st.GetConfirmLayer() != "group:contractors" || st.GetOwnerLogin() != "alice" {
		t.Errorf("the status after the renewal: %v", st)
	}
	// RenewNow renews a certificate that is not due (the new network access gives a longer one).
	if err := x.a.renew(ctx, nil); err != nil || len(x.calls) != 3 {
		t.Fatalf("a certificate that is not due: %v, %d calls", err, len(x.calls))
	}
	x.a.RenewNow()
	if err := x.a.renew(ctx, nil); err != nil || len(x.calls) != 4 {
		t.Fatalf("RenewNow with a certificate that is not due: %v, %d calls", err, len(x.calls))
	}
}

// TestEndSession (plan 68 §4.6, question 595, CON-01): with connection.end_session and a short limit, a disconnect of
// the user writes the mark and removes the operational certificate; with the mark the agent asks for no operational
// certificate; RenewNow (a login) clears the mark. Without the setting, or with a long limit: no mark.
func TestEndSession(t *testing.T) {
	unixOnly(t)
	on := &apiv1.Setting{Key: "connection.end_session", Value: `"on"`, Rule: "locked", Source: "network"}
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		setting []*apiv1.Setting
		limit   time.Duration
		mark    bool
	}{{"on, 8 hours", []*apiv1.Setting{on}, 8 * time.Hour, true},
		{"off", nil, 8 * time.Hour, false},
		{"on, 180 days", []*apiv1.Setting{on}, 180 * 24 * time.Hour, false}} {
		x := newAccessAgent(t, c.setting...)
		x.a.state.ConfirmLimitMs = c.limit.Milliseconds()
		if st := x.a.Status(); st.GetEndSession() != (c.setting != nil) {
			t.Errorf("%s: end_session in the status: %v", c.name, st.GetEndSession())
		}
		if err := x.a.disconnectNebula(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
		st := x.a.Status()
		if (st.GetAccessEndedMs() != 0) != c.mark {
			t.Errorf("%s: the mark %d", c.name, st.GetAccessEndedMs())
		}
		op, _ := x.a.gens.Read("operational.crt")
		if (len(op) == 0) != c.mark {
			t.Errorf("%s: the operational certificate after the disconnect: %d bytes", c.name, len(op))
		}
		if !c.mark {
			continue
		}
		if host, _ := x.a.gens.Read("host.crt"); len(host) == 0 {
			t.Errorf("%s: no host certificate (the bootstrap certificate)", c.name)
		}
		if err := x.a.connectNebula(); err != nil {
			t.Fatal(err)
		}
		// The bootstrap certificate is not due, and the mark stops the operational one: only the question for the
		// limit (S-550), without a certificate; a failed question is no error of the step.
		if err := x.a.renew(ctx, nil); err != nil || len(x.calls) != 1 || x.calls[0].GetOperational() ||
			x.calls[0].GetBootstrap() {
			t.Errorf("%s: a renewal with the mark: %v, %v", c.name, err, x.calls)
		}
		// A bootstrap certificate that is due: only the bootstrap certificate.
		x.now = x.now.Add(50 * 24 * time.Hour)
		_ = x.a.renew(ctx, nil)
		if len(x.calls) != 2 || x.calls[1].GetOperational() || !x.calls[1].GetBootstrap() {
			t.Errorf("%s: the renewal of the bootstrap certificate with the mark: %v", c.name, x.calls)
		}
		r, err := (&localService{x.a}).RenewNow(self(), connect.NewRequest(&localv1.RenewNowRequest{}))
		if err != nil || !r.Msg.GetMarkCleared() {
			t.Fatalf("%s: RenewNow: %v %v", c.name, r, err)
		}
		if _, err := os.Stat(filepath.Join(x.a.opt.Dir, accessMarkFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the mark after RenewNow: %v", c.name, err)
		}
		_ = x.a.renew(ctx, nil)
		if len(x.calls) != 3 || !x.calls[2].GetOperational() {
			t.Errorf("%s: the renewal after the login: %v", c.name, x.calls)
		}
	}
}

// TestRenewNowWindow (S-548): RenewNow has the action use, so each local user of an active session can call it. Many
// calls in a time window give one forced renewal; the next window gives one more. A call does not stop the running
// step, only the long-poll of the configuration.
func TestRenewNowWindow(t *testing.T) {
	x := newAccessAgent(t)
	x.reply = func(*apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
		return &apiv1.RenewResponse{Certs: &apiv1.CertBundle{OperationalCert: x.issue(t, x.now, 8*time.Hour)},
			State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, UserDevice: true,
			ConfirmLimitMs: (8 * time.Hour).Milliseconds(), ConfirmDueMs: x.now.Add(8 * time.Hour).UnixMilli()}, nil
	}
	ctx := context.Background()
	if err := x.a.renew(ctx, nil); err != nil || len(x.calls) != 1 {
		t.Fatalf("the first renewal (due): %v, %d calls", err, len(x.calls))
	}
	stepCtx, stepCancel := context.WithCancel(ctx)
	defer stepCancel()
	x.a.stepCancel.Store(&stepCancel)
	mallory := context.WithValue(withPeer(ctx, "mallory", unixUser(4242)), callerKey{},
		caller{localUser: unixUser(4242), pid: 2, start: 2})
	l := &localService{x.a}
	for i := range 20 {
		x.now = x.now.Add(time.Second)
		pollCtx, pollCancel := context.WithCancel(ctx)
		x.a.pollCancel.Store(&pollCancel)
		if _, err := l.RenewNow(mallory, connect.NewRequest(&localv1.RenewNowRequest{})); err != nil {
			t.Fatal(err)
		}
		if i == 0 && pollCtx.Err() == nil {
			t.Error("the first RenewNow did not end the long-poll")
		}
		pollCancel()
		if err := x.a.renew(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	if stepCtx.Err() != nil {
		t.Error("RenewNow stopped the running step")
	}
	if len(x.calls) != 2 {
		t.Errorf("20 calls of RenewNow in 20 seconds: %d renewals, want 1", len(x.calls)-1)
	}
	x.now = x.now.Add(renewNowWindow)
	if _, err := l.RenewNow(mallory, connect.NewRequest(&localv1.RenewNowRequest{})); err != nil {
		t.Fatal(err)
	}
	if _ = x.a.renew(ctx, nil); len(x.calls) != 3 {
		t.Errorf("RenewNow after the window: %d renewals, want 2", len(x.calls)-1)
	}
}

// TestEndSessionStaleMark (S-550): the mark of connection.end_session applies only with the setting and a short limit.
// Without the setting, the agent removes the mark and asks for the operational certificate. With the mark, the agent
// asks the node for its limit at most once an hour (no certificate); when the limit is not short any more (the admin
// turned the confirmation limit off), the agent removes the mark.
func TestEndSessionStaleMark(t *testing.T) {
	unixOnly(t)
	on := &apiv1.Setting{Key: "connection.end_session", Value: `"on"`, Rule: "locked", Source: "network"}
	ctx := context.Background()
	markFile := func(x *accessAgent) string { return filepath.Join(x.a.opt.Dir, accessMarkFile) }

	// The setting is off now: the old mark does not apply.
	x := newAccessAgent(t)
	if err := os.WriteFile(markFile(x), []byte(`{"since_ms":1,"by":"alice"}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if st := x.a.Status(); st.GetAccessEndedMs() != 0 {
		t.Errorf("the status shows a mark without the setting: %d", st.GetAccessEndedMs())
	}
	_ = x.a.renew(ctx, nil)
	if len(x.calls) != 1 || !x.calls[0].GetOperational() {
		t.Errorf("a renewal with a mark without the setting: %v", x.calls)
	}
	if _, err := os.Stat(markFile(x)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the mark without the setting stays: %v", err)
	}

	// The setting is on, the device has the mark; the admin turns the confirmation limit off.
	x = newAccessAgent(t, on)
	if err := x.a.disconnectNebula(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := x.a.connectNebula(); err != nil {
		t.Fatal(err)
	}
	x.reply = func(*apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
		return &apiv1.RenewResponse{State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, UserDevice: true}, nil
	}
	_ = x.a.renew(ctx, nil)
	if len(x.calls) != 1 || x.calls[0].GetOperational() {
		t.Fatalf("the question for the limit with the mark: %v", x.calls)
	}
	if _ = x.a.renew(ctx, nil); len(x.calls) != 2 || !x.calls[1].GetOperational() {
		t.Errorf("the renewal after the limit went off: %v", x.calls)
	}
	if _, err := os.Stat(markFile(x)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the mark stays without a short limit: %v", err)
	}

	// The limit stays short: one question an hour, the mark stays.
	x = newAccessAgent(t, on)
	if err := x.a.disconnectNebula(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	x.reply = func(*apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
		return &apiv1.RenewResponse{State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, UserDevice: true,
			ConfirmLimitMs: (8 * time.Hour).Milliseconds()}, nil
	}
	_ = x.a.renew(ctx, nil)
	x.now = x.now.Add(30 * time.Minute)
	_ = x.a.renew(ctx, nil)
	if len(x.calls) != 1 || x.calls[0].GetOperational() {
		t.Errorf("the questions in the first hour: %v", x.calls)
	}
	x.now = x.now.Add(31 * time.Minute)
	if _ = x.a.renew(ctx, nil); len(x.calls) != 2 || x.calls[1].GetOperational() {
		t.Errorf("the question after an hour: %v", x.calls)
	}
	if x.a.accessEnded() == 0 {
		t.Error("the mark went with a short limit")
	}
}

// TestRotationObeysMark (S-555): a key rotation of a device with the mark of connection.end_session installs only the
// bootstrap certificate of the answer, not the operational one (it comes only after a login on the device).
func TestRotationObeysMark(t *testing.T) {
	unixOnly(t)
	on := &apiv1.Setting{Key: "connection.end_session", Value: `"on"`, Rule: "locked", Source: "network"}
	x := newAccessAgent(t, on)
	if err := x.a.disconnectNebula(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	nebPub, signer, err := x.a.keys.Make(SlotNext)
	if err != nil {
		t.Fatal(err)
	}
	boot, op := x.issue(t, x.now, 90*24*time.Hour), x.issue(t, x.now, 8*time.Hour)
	x.a.serviceKeysSent.Store("sid", []byte("the key of a service with the old device key"))
	if err := x.a.commitRotation(x.a.newClient(), &pendingKeys{epoch: 1, signer: signer, nebulaPub: nebPub},
		&apiv1.CertBundle{BootstrapCert: boot, OperationalCert: op}); err != nil {
		t.Fatal(err)
	}
	if _, ok := x.a.serviceKeysSent.Load("sid"); ok {
		t.Error("a record of a service key before the rotation still counts (S-611)")
	}
	if got, _ := x.a.gens.Read("operational.crt"); len(got) != 0 {
		t.Error("the rotation installed the operational certificate with the mark")
	}
	if got, _ := x.a.gens.Read("bootstrap.crt"); !bytes.Equal(got, boot) {
		t.Error("the rotation did not install the new bootstrap certificate")
	}
}

// TestRenewFailedInStatus (S-556): the status has the time of the first renewal try without an answer of a server node
// since the last answer; an answer (also a refusal) clears it.
func TestRenewFailedInStatus(t *testing.T) {
	x := newAccessAgent(t)
	ctx := context.Background()
	if st := x.a.Status(); st.GetRenewFailedMs() != 0 {
		t.Fatalf("before a try: %d", st.GetRenewFailedMs())
	}
	t0 := x.now
	_ = x.a.renew(ctx, nil) // no reply: Unavailable
	x.now = x.now.Add(time.Minute)
	_ = x.a.renew(ctx, nil)
	if st := x.a.Status(); st.GetRenewFailedMs() != t0.UnixMilli() || len(x.calls) != 2 {
		t.Errorf("after two failed tries: %d, want %d (%d calls)", st.GetRenewFailedMs(), t0.UnixMilli(), len(x.calls))
	}
	x.reply = refuse
	_ = x.a.renew(ctx, nil)
	if st := x.a.Status(); st.GetRenewFailedMs() != 0 {
		t.Errorf("after a refusal: %d", st.GetRenewFailedMs())
	}
}

// TestRefusalInTheFuture (S-557): a refusal time after now (the clock went back, for example a correction by NTP)
// counts as now: the agent asks again refusalRetry after now, not when the clock passes the old time of the refusal.
func TestRefusalInTheFuture(t *testing.T) {
	x := newAccessAgent(t)
	x.reply = refuse
	ctx := context.Background()
	_ = x.a.renew(ctx, nil)
	x.now = x.now.Add(-3 * time.Hour) // the clock was 3 hours ahead at the refusal
	if _ = x.a.renew(ctx, nil); len(x.calls) != 1 {
		t.Errorf("at once after the correction of the clock: %d calls, want 1", len(x.calls))
	}
	x.now = x.now.Add(refusalRetry + time.Minute)
	if _ = x.a.renew(ctx, nil); len(x.calls) != 2 {
		t.Errorf("11 minutes after the correction of the clock: %d calls, want 2", len(x.calls))
	}
}
