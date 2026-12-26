package admin

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestConfirmationText (plan 68 §4.3, CON-08, USE-06, USE-11, USE-18): the texts of the result of the confirmation in
// the login answer, with the time of day of a short limit, and whether a second IdP login with prompt=login helps.
func TestConfirmationText(t *testing.T) {
	now := time.Date(2027, 1, 8, 17, 30, 0, 0, time.UTC)
	short := (8 * time.Hour).Milliseconds()
	for _, c := range []struct {
		conf    *apiv1.DeviceConfirmation
		device  bool
		want    string
		renew   bool
		promptL bool
	}{
		{nil, false, "", false, false},
		{&apiv1.DeviceConfirmation{Result: "confirmed", ConfirmDueMs: now.Add(8 * time.Hour).UnixMilli(),
			ConfirmLimitMs: short}, false, "Network access until tomorrow 01:30.", true, false},
		{&apiv1.DeviceConfirmation{Result: "confirmed", ConfirmDueMs: now.Add(180 * 24 * time.Hour).UnixMilli(),
			ConfirmLimitMs: (180 * 24 * time.Hour).Milliseconds()}, false,
			"This device is confirmed until 2027-07-07.", true, false},
		{&apiv1.DeviceConfirmation{Result: "not-necessary", ConfirmLimitMs: short}, false,
			"The network access did not change (it started less than 1 h ago).", true, false},
		{&apiv1.DeviceConfirmation{Result: "not-necessary", ConfirmLimitMs: (4 * time.Hour).Milliseconds()}, false,
			"The network access did not change (it started less than 30 min ago).", true, false},
		{&apiv1.DeviceConfirmation{Result: "failed", Reason: "no-quorum", ConfirmLimitMs: short}, false,
			"The server nodes can not start your network access now (no quorum). Try again later.", false, false},
		{&apiv1.DeviceConfirmation{Result: "failed", Reason: "auth-time", ConfirmLimitMs: short}, false,
			"Your identity provider did not ask for your login again. Tell your admin.", false, true},
		{&apiv1.DeviceConfirmation{Result: "failed", Reason: "auth-time", ConfirmLimitMs: short}, true,
			"Your identity provider did not ask for your login again. Log in with the browser on this device " +
				"(magrathea login -idp <name>, without -device).", false, false},
		{&apiv1.DeviceConfirmation{Result: "failed", Reason: "not-owner"}, false,
			"This device belongs to another user: its network access did not change.", false, false},
		{&apiv1.DeviceConfirmation{Result: "failed", Reason: "refused"}, false,
			"The server nodes did not start the network access of this device.", false, false},
	} {
		got := ConfirmationText(c.conf, now, c.device)
		if got != c.want {
			t.Errorf("%v: %q, want %q", c.conf, got, c.want)
		}
		if RenewAfterLogin(c.conf) != c.renew {
			t.Errorf("%v: RenewAfterLogin %v", c.conf, !c.renew)
		}
		if FreshIdpLogin(c.conf) != (c.conf.GetReason() == "auth-time") {
			t.Errorf("%v: FreshIdpLogin", c.conf)
		}
		if strings.Contains(strings.ToLower(got), "session") {
			t.Errorf("the word session: %q", got)
		}
	}
}

// TestPeerAccessTexts (plan 68 §4.5, §4.7, §8.3): the end of the network access of a WireGuard peer with the time of
// day today and tomorrow, the date later; the login names the own peers that end with the network access (604).
func TestPeerAccessTexts(t *testing.T) {
	now := time.Date(2027, 1, 8, 9, 0, 0, 0, time.Local)
	at := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	for _, c := range []struct {
		p    *apiv1.WireGuardPeerInfo
		want string
	}{
		{&apiv1.WireGuardPeerInfo{State: "active", EndMs: at(30 * 24 * time.Hour), AccessEndMs: at(8 * time.Hour)},
			"active, network access until 17:00"},
		{&apiv1.WireGuardPeerInfo{State: "active", EndMs: at(30 * 24 * time.Hour), AccessEndMs: at(20 * time.Hour)},
			"active, network access until tomorrow 05:00"},
		{&apiv1.WireGuardPeerInfo{State: "active", EndMs: at(60 * 24 * time.Hour), AccessEndMs: at(30 * 24 * time.Hour)},
			"active, network access until 2027-02-07"},
		{&apiv1.WireGuardPeerInfo{State: "access-ended", EndMs: at(30 * 24 * time.Hour), AccessEndMs: at(-time.Hour)},
			"network access ended at 08:00 (renew it)"},
	} {
		if got := WireGuardPeerStateAt(c.p, now); got != c.want {
			t.Errorf("the state: %q, want %q", got, c.want)
		}
	}
	v := &apiv1.ListWireGuardResponse{Peers: []*apiv1.WireGuardPeerInfo{
		{Id: "wgp_1", OwnerLogin: "bob", State: "active", AccessEndMs: at(time.Hour)},
		{Id: "wgp_2", OwnerLogin: "bob", State: "access-ended", AccessEndMs: at(-time.Hour)},
		{Id: "wgp_3", OwnerLogin: "bob", State: "active"},
		{Id: "wgp_4", OwnerLogin: "carol", State: "active", AccessEndMs: at(time.Hour)},
	}}
	if got, want := PeersLoginText(v, "bob"), "2 of your WireGuard peers end with the network access: renew them "+
		"(magrathea wireguard renew -all, or \"Renew all my peers\")."; got != want {
		t.Errorf("the login text: %q, want %q", got, want)
	}
	if got := PeersLoginText(v, "dave"); got != "" {
		t.Errorf("no peers: %q", got)
	}
}

// TestLimitTexts (plan 68 §4.5, §5, USE-09, USE-14, CON-16): the limits in hours, the effective limit of a user with
// its layer, the limits of a group, the mark of a device with a short limit in the device list, and the filters.
func TestLimitTexts(t *testing.T) {
	if got := LimitText((8 * time.Hour).Milliseconds()); got != "8 h" {
		t.Errorf("LimitText 8h: %q", got)
	}
	if got := LimitText((30 * 24 * time.Hour).Milliseconds()); got != "30 days" {
		t.Errorf("LimitText 30d: %q", got)
	}
	u := &apiv1.User{EffectiveConfirmMs: (8 * time.Hour).Milliseconds(), EffectiveConfirmLayer: "group:contractors",
		ConfirmGroups: 2, EffectiveIdleMs: (30 * 24 * time.Hour).Milliseconds(), EffectiveIdleLayer: "network"}
	if got, want := EffectiveLimitsText(u), "idle 30 days (network), confirmation 8 h (group:contractors, the shortest "+
		"of 2 groups)"; got != want {
		t.Errorf("EffectiveLimitsText: %q, want %q", got, want)
	}
	if got := EffectiveLimitsText(&apiv1.User{}); got != "" {
		t.Errorf("EffectiveLimitsText of a removed user: %q", got)
	}
	g := &apiv1.Group{IdleMs: -1, ConfirmMs: (8 * time.Hour).Milliseconds()}
	if got := GroupLimitsText(g); got != "confirmation 8 h" {
		t.Errorf("GroupLimitsText: %q", got)
	}
	if got := GroupLimitsText(&apiv1.Group{IdleMs: -1, ConfirmMs: -1}); got != "" {
		t.Errorf("GroupLimitsText without values: %q", got)
	}
	now := time.Date(2027, 1, 8, 14, 0, 0, 0, time.Local)
	short := &apiv1.Device{Owner: "bob", ConfirmLimitMs: (8 * time.Hour).Milliseconds(),
		ConfirmDueMs: now.Add(3 * time.Hour).UnixMilli(), State: apiv1.DeviceState_DEVICE_STATE_ACTIVE}
	if got := IdleText(short, now); got != "" {
		t.Errorf("a short limit before the warning: %q", got)
	}
	short.ConfirmDueMs = now.Add(time.Hour).UnixMilli()
	if got := IdleText(short, now); got != "confirmation due at 15:00" {
		t.Errorf("a short limit in the warning: %q", got)
	}
	if !MatchDeviceState(short, "short-limit") || MatchDeviceState(&apiv1.Device{Owner: "bob",
		ConfirmLimitMs: (180 * 24 * time.Hour).Milliseconds()}, "short-limit") {
		t.Error("the filter short-limit")
	}
	short.IdleReason = "confirmation due: no confirmation for 8 hours; the owner must log in on this device"
	if MatchDeviceState(short, "waiting") {
		t.Error("an ended network access of a short limit is not waiting for an admin")
	}
	if !MatchDeviceState(&apiv1.Device{IdleReason: "idle: no renewal"}, "waiting") {
		t.Error("an idle device waits")
	}
}

// TestIdpAuthTimeText (plan 68 §4.3, SEC-15): magrathea admin idp shows the users whose last IdP login had no auth_time.
func TestIdpAuthTimeText(t *testing.T) {
	if got := IdpAuthTimeText(&apiv1.Idp{LoginsWithoutAuthTime: 3, LoginsWithAuthTime: 2}); got !=
		"no auth_time in the last login of 3 of 5 users: they can not start a network access with a confirmation "+
			"limit of 24 hours or shorter" {
		t.Errorf("without auth_time: %q", got)
	}
	if got := IdpAuthTimeText(&apiv1.Idp{LoginsWithAuthTime: 2}); got != "sent in the last login of 2 users" {
		t.Errorf("with auth_time: %q", got)
	}
	if got := IdpAuthTimeText(&apiv1.Idp{}); got != "" {
		t.Errorf("no logins: %q", got)
	}
	if !strings.Contains(IdpText(&apiv1.Idp{LoginsWithoutAuthTime: 1}), "auth_time:   no auth_time") {
		t.Errorf("IdpText: %s", IdpText(&apiv1.Idp{LoginsWithoutAuthTime: 1}))
	}
}

// TestRenewedAfterLogin (plan 68 §4.6, step f: the VM test auto-restricted): "The network access is renewed." only
// when the agent has the due time of the confirmation, not already when the old certificate is still in use.
func TestRenewedAfterLogin(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	due := now.Add(time.Hour).UnixMilli()
	st := func(confirmDue int64) *localv1.GetStatusResponse {
		return &localv1.GetStatusResponse{ConfirmDueMs: confirmDue, Certificates: []*localv1.LocalCertificate{{
			Kind: "operational", InUse: true, NotAfterMs: now.Add(30 * time.Minute).UnixMilli()}}}
	}
	confirmed := &apiv1.DeviceConfirmation{Result: "confirmed", ConfirmDueMs: due}
	if RenewedAfterLogin(st(due-600_000), confirmed, now) {
		t.Error("renewed with the old due time")
	}
	if !RenewedAfterLogin(st(due), confirmed, now) {
		t.Error("not renewed with the new due time")
	}
	if !RenewedAfterLogin(st(due-600_000), &apiv1.DeviceConfirmation{Result: "not-necessary"}, now) {
		t.Error("not-necessary: the certificate in use is sufficient")
	}
	if RenewedAfterLogin(&localv1.GetStatusResponse{ConfirmDueMs: due}, confirmed, now) {
		t.Error("renewed without an operational certificate")
	}
	// A new limit (a group limit) with the result not-necessary: the agent has the new limit only after its renewal.
	hour := time.Hour.Milliseconds()
	old := st(due)
	old.ConfirmLimitMs = 180 * 24 * hour
	if RenewedAfterLogin(old, &apiv1.DeviceConfirmation{Result: "not-necessary", ConfirmLimitMs: hour}, now) {
		t.Error("renewed with the old confirmation limit")
	}
	old.ConfirmLimitMs = hour
	if !RenewedAfterLogin(old, &apiv1.DeviceConfirmation{Result: "not-necessary", ConfirmLimitMs: hour}, now) {
		t.Error("not renewed with the new confirmation limit")
	}
	ended := st(due)
	ended.AccessEndedMs = 1
	if RenewedAfterLogin(ended, confirmed, now) {
		t.Error("renewed with the mark of connection.end_session")
	}
}
