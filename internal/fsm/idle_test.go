package fsm

import (
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/statemodel"
)

const day = int64(24 * 3600_000)

func (n *adminNet) idle(deviceID string) *statemodel.Idle {
	n.t.Helper()
	d, err := statemodel.DeviceIdle(ctx, n.db, deviceID)
	if err != nil || d == nil {
		n.t.Fatalf("DeviceIdle(%s): %v %v", deviceID, d, err)
	}
	return d
}

func (n *adminNet) preview(list []*raftv1.Operation) *Review {
	n.t.Helper()
	rv, err := Preview(ctx, n.db, n.owner.user, list, n.now)
	if err != nil {
		n.t.Fatalf("preview: %v", err)
	}
	return rv
}

// TestIdleLimits (release 0.28, plan 35, ADR-0059; questions 238 to 243): the limits start with the gate; the
// defaults (user devices: idle 30 days, confirmation 180 days; service devices: off); the layers; the minimum; the
// risk of a longer value; the confirmation of a service device by an admin and of a user device by a login.
func TestIdleLimits(t *testing.T) {
	n := newAdminNet(t)
	if d := n.idle(n.owner.device); d.Started || d.Refusal(time.UnixMilli(n.now+365*day)) != "" {
		t.Fatalf("before the gate: %+v", d)
	}
	n.enableAll()
	var start int64
	if err := n.db.QueryRow(`SELECT idle_start_ms FROM networks`).Scan(&start); err != nil || start == 0 {
		t.Fatalf("the start of the limits: %d %v", start, err)
	}
	d := n.idle(n.owner.device)
	if !d.UserDevice || d.Idle != 30*24*time.Hour || d.IdleLayer != "network" || d.Confirm != 180*24*time.Hour ||
		d.IdleAtMs < start+30*day || d.ConfirmDueMs < start+180*day {
		t.Fatalf("the defaults of a user device: %+v", d)
	}
	if r := d.Refusal(time.UnixMilli(d.IdleAtMs - 1)); r != "" {
		t.Errorf("before the idle time: %q", r)
	}
	if r := d.Refusal(time.UnixMilli(d.IdleAtMs)); !strings.Contains(r, "idle: no renewal for longer than 30 days") ||
		!strings.Contains(r, "the owner must log in on this device") {
		t.Errorf("idle: %q", r)
	}

	// A service device: off by default; a profile value is shorter than off (low); the confirmation by an admin.
	prf := n.profile("srv")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, n.token("srv", "profile", prf.Id, "auto", 0)), nil)))
	mustApply(t, n.apply(n.enroll("srv", "srv-1", nil)))
	var srv string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'srv-1'`).Scan(&srv); err != nil {
		t.Fatal(err)
	}
	if d := n.idle(srv); d.UserDevice || d.Idle != 0 || d.Confirm != 0 || d.Refusal(time.UnixMilli(n.now+3650*day)) != "" {
		t.Fatalf("a service device: %+v", d)
	}
	set := ops(&raftv1.SetIdleLimit{SubjectId: prf.Id, IdleMs: 10 * day, ConfirmMs: -1})
	if rv := n.preview(set); rv.Risk != RiskLow {
		t.Errorf("a profile limit under off: risk %v", rv.Risk)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, set, nil)))
	if d := n.idle(srv); d.Idle != 10*24*time.Hour || d.IdleLayer != "profile" ||
		!strings.Contains(d.Refusal(time.UnixMilli(d.IdleAtMs)), "an admin must confirm this device") {
		t.Fatalf("the profile limit: %+v", d)
	}
	before := n.idle(srv).IdleAtMs
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ConfirmDevice{DeviceId: srv}), nil)))
	if after := n.idle(srv).IdleAtMs; after < before {
		t.Errorf("the confirmation moved the idle time back: %d < %d", after, before)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ConfirmDevice{DeviceId: n.owner.device}), nil)),
		"a login of its owner")

	// The checks: the minimum, -1 only under the network, the confirmation not shorter than the idle limit.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetIdleLimit{SubjectId: srv, IdleMs: day, ConfirmMs: -1}), nil)),
		"minimum")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: -1}), nil)), "-1 inherit")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetIdleLimit{SubjectId: srv, IdleMs: 20 * day,
		ConfirmMs: 10 * day}), nil)), "shorter than the idle limit")
	// After the gate check/session-limit (plan 68) a group is a subject (TestSessionLimitGate: before it).
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetIdleLimit{SubjectId: "grp_x", IdleMs: -1, ConfirmMs: -1}), nil)),
		"no group")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetIdleLimit{SubjectId: "x_1", IdleMs: -1, ConfirmMs: -1}), nil)),
		"not a user, a group, a profile or a device")

	// The risk (question 239): longer than the layer above is high (the network: critical), with a warning.
	if rv := n.preview(ops(&raftv1.SetIdleLimit{SubjectId: n.owner.user, IdleMs: 90 * day, ConfirmMs: -1})); rv.Risk != RiskHigh ||
		!strings.Contains(strings.Join(rv.Warnings, "\n"), "is longer than the layer above: 90 days (above: 30 days)") {
		t.Errorf("a longer user limit: %v %v", rv.Risk, rv.Warnings)
	}
	if rv := n.preview(ops(&raftv1.SetIdleLimit{SubjectId: n.owner.device, IdleMs: 0, ConfirmMs: -1})); rv.Risk != RiskHigh {
		t.Errorf("off under a duration: %v", rv.Risk)
	}
	longerNet := &raftv1.SetNetworkIdle{IdleUserMs: 60 * day, ConfirmUserMs: 180 * day}
	if rv := n.preview(ops(longerNet)); rv.Risk != RiskCritical {
		t.Errorf("a longer network default: %v", rv.Risk)
	}
	shorterNet := &raftv1.SetNetworkIdle{IdleUserMs: 14 * day, ConfirmUserMs: 90 * day}
	if rv := n.preview(ops(shorterNet)); rv.Risk != RiskMedium {
		t.Errorf("a shorter network default: %v", rv.Risk)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(shorterNet), nil)))
	if d := n.idle(n.owner.device); d.Idle != 14*24*time.Hour || d.Confirm != 90*24*time.Hour {
		t.Errorf("the new network defaults: %+v", d)
	}

	// The login of the owner (command 49, a credential node) confirms the device; another user can not
	// (TestSessionLimitConfirmTime: a time after the time of the state, plan 68 §4.3).
	login := func(user string, at int64) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_CONFIRM_DEVICE_LOGIN,
			&raftv1.ConfirmDeviceLogin{DeviceId: n.owner.device, UserId: user, TimeMs: at})
	}
	wantReject(t, n.apply(login("usr_nobody", n.now)), "does not own")
	mustApply(t, n.apply(login(n.owner.user, n.now)))
	var confirmed int64
	if err := n.db.QueryRow(`SELECT confirmed_ms FROM devices WHERE id = ?`, n.owner.device).Scan(&confirmed); err != nil ||
		confirmed != n.now {
		t.Errorf("the confirmation of the login: %d %v", confirmed, err)
	}
	if d := n.idle(n.owner.device); d.ConfirmDueMs != max(confirmed, start)+90*day {
		t.Errorf("the confirmation time after the login: %+v", d)
	}
}

// TestSettingSince (release 0.28, plan 36): a newer setting key (punchy) only when all server nodes know it.
func TestSettingSince(t *testing.T) {
	n := newAdminNet(t)
	set := ops(&raftv1.SetSetting{Key: "punchy", Value: `"off"`, Layer: "network", Rule: "advanced"})
	wantReject(t, n.apply(n.changeSet(n.owner, set, nil)), "needs a newer Magrathea")
	n.enableAll()
	mustApply(t, n.apply(n.changeSet(n.owner, set, nil)))
}

// TestIdleMaximum (S-33, SR-2026-12-02): after the gate check/fixes-0.30 a limit value longer than IdleMaximum is
// refused (it overflowed time.Duration and wrapped to a short limit or to off).
func TestIdleMaximum(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetIdleLimit{SubjectId: n.owner.user, IdleMs: 18446744773710,
		ConfirmMs: -1}), nil)), "longer than the maximum")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNetworkIdle{IdleUserMs: 18446744773710}), nil)),
		"longer than the maximum")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetIdleLimit{SubjectId: n.owner.user,
		IdleMs: statemodel.IdleMaximum.Milliseconds(), ConfirmMs: -1}), nil)))
}

// TestSettingSinceFeatures (release 0.33, P-11 of the review of plan 41): each Since of the catalogue is a feature
// that the server nodes report; else the key could never pass the gate.
func TestSettingSinceFeatures(t *testing.T) {
	have := Features()
	n := 0
	for _, d := range settings.Catalogue {
		if d.Since == "" {
			continue
		}
		n++
		if !slices.Contains(have, d.Since) {
			t.Errorf("%s: the feature %s is not reported by the nodes", d.Key, d.Since)
		}
	}
	if n < 2 {
		t.Errorf("%d keys with Since: punchy and connection.user_disconnect have it", n)
	}
}
