package devclient

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestAccessStates (plan 68 §4.5, USE-07, USE-18, USE-19, USE-21): the three states from the due time and the limit,
// the texts of a short and of a long limit, the time of day (and the day when it is not today), the text for another
// user than the owner, and the end without an answer of the server nodes.
func TestAccessStates(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	now := time.Date(2027, 1, 8, 14, 0, 0, 0, loc)
	h := func(d float64) int64 { return now.Add(time.Duration(d * float64(time.Hour))).UnixMilli() }
	short := (8 * time.Hour).Milliseconds()
	long := (180 * 24 * time.Hour).Milliseconds()
	for _, c := range []struct {
		name   string
		st     *localv1.GetStatusResponse
		viewer string
		state  string
		text   string
		login  bool
	}{
		{"short, information", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short, ConfirmDueMs: h(3.5)}, "",
			AccessInfo, "Network access until 17:30", false},
		{"short, warning", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short, ConfirmDueMs: h(1.5)}, "",
			AccessWarning, "Network access until 15:30. Log in to continue.", true},
		{"short, tomorrow", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short, ConfirmDueMs: h(12.5)}, "",
			AccessInfo, "Network access until tomorrow 02:30", false},
		{"short, the last minutes", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short,
			ConfirmDueMs: h(0.1), RefusedReason: "access-ending", RenewalRefused: "access-ending: …"}, "",
			AccessWarning, "Network access until 14:06. Log in to continue.", true},
		{"short, ended", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short, ConfirmDueMs: h(-1),
			RefusedReason: "confirmation-due", RefusedMs: h(-0.5)}, "", AccessEnded,
			"Network access ended. Log in to connect again.", true},
		{"short, ended, no server node", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short,
			ConfirmDueMs: h(-1), RefusedMs: h(-2), RenewFailedMs: h(-0.5)}, "", AccessEnded,
			"Network access ended, and no server node answers. You can not log in now. Tell your admin.", false},
		// S-556: the agent did not ask after the end (a sleep over the end; the app while the VPN is off), or its
		// first try failed less than 2 minutes ago: the login can work.
		{"short, ended, no try yet", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short,
			ConfirmDueMs: h(-1), RefusedMs: h(-2)}, "", AccessEnded, "Network access ended. Log in to connect again.", true},
		{"short, ended, a failed try before the end", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short,
			ConfirmDueMs: h(-1), RenewFailedMs: h(-1.5)}, "", AccessEnded, "Network access ended. Log in to connect again.",
			true},
		{"short, ended, the first try failed just now", &localv1.GetStatusResponse{UserDevice: true,
			ConfirmLimitMs: short, ConfirmDueMs: h(-8), RenewFailedMs: h(-0.01)}, "", AccessEnded,
			"Network access ended. Log in to connect again.", true},
		{"short, another user", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short, ConfirmDueMs: h(1.5),
			OwnerLogin: "alice"}, "bob", AccessWarning,
			"The network access of this device ends at 15:30. Its owner alice must log in on it.", false},
		{"short, ended, another user", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short,
			ConfirmDueMs: h(-1), RefusedMs: h(-0.5), OwnerLogin: "alice"}, "bob", AccessEnded,
			"The network access of this device ended. Its owner alice must log in on it.", false},
		{"short, ended by a disconnect", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: short,
			ConfirmDueMs: h(3), AccessEndedMs: h(-0.2)}, "", AccessEnded,
			"Network access ended at the disconnect. Log in to start it again.", true},
		// The gallery review M4: while the device is disconnected, a login can not start the network access.
		{"short, ended by a disconnect, still disconnected", &localv1.GetStatusResponse{UserDevice: true,
			ConfirmLimitMs: short, ConfirmDueMs: h(3), AccessEndedMs: h(-0.2), DisconnectedMs: h(-0.2)}, "", AccessEnded,
			"Network access ended at the disconnect. Connect, then log in on this device to start it again.", false},
		{"long, nothing", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: long, ConfirmDueMs: h(24 * 20)}, "",
			"", "", false},
		{"long, warning", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: long, ConfirmDueMs: h(24 * 10)}, "",
			AccessWarning, "Confirmation due on 2027-01-18. Log in on this device before this date.", true},
		{"an older node: no limit, a due time in 10 days", &localv1.GetStatusResponse{UserDevice: true,
			ConfirmDueMs: h(24 * 10)}, "", AccessWarning,
			"Confirmation due on 2027-01-18. Log in on this device before this date.", true},
		{"a service device", &localv1.GetStatusResponse{ConfirmLimitMs: long, ConfirmDueMs: h(24 * 10)}, "",
			AccessWarning, "Confirmation due on 2027-01-18: an admin must confirm this device " +
				"(magrathea admin device confirm-idle).", false},
		{"idle", &localv1.GetStatusResponse{UserDevice: true, ConfirmLimitMs: long, ConfirmDueMs: h(24 * 100),
			RefusedReason: "idle", RenewalRefused: "idle: no renewal for longer than 30 days; the owner must log in"}, "",
			AccessEnded, "The server nodes refuse new certificates: idle: no renewal for longer than 30 days; the owner " +
				"must log in. Log in on this device to connect again.", true},
		{"off", &localv1.GetStatusResponse{UserDevice: true}, "", "", "", false},
	} {
		got := AccessOf(c.st, now, c.viewer)
		if got.State != c.state || got.Text != c.text || got.Login != c.login {
			t.Errorf("%s: %+v\nwant %s %q login %v", c.name, got, c.state, c.text, c.login)
		}
		if strings.Contains(strings.ToLower(got.Text), "session") {
			t.Errorf("%s: the text uses the word session: %q", c.name, got.Text)
		}
	}
}

// TestAccessTime (plan 68 §4.5, USE-09): the time of day today, "tomorrow" and the date with the time later.
func TestAccessTime(t *testing.T) {
	now := time.Date(2027, 1, 8, 23, 0, 0, 0, time.UTC)
	for ms, want := range map[int64]string{
		now.Add(30 * time.Minute).UnixMilli():   "23:30",
		now.Add(3 * time.Hour).UnixMilli():      "tomorrow 02:00",
		now.Add(3 * 24 * time.Hour).UnixMilli(): "2027-01-11 23:00",
		now.Add(-24 * time.Hour).UnixMilli():    "2027-01-07 23:00",
	} {
		if got := AccessTime(ms, now); got != want {
			t.Errorf("AccessTime %v: %q, want %q", time.UnixMilli(ms).UTC(), got, want)
		}
	}
}

// TestLoginClearsMark (S-550): a login on the device ends the mark of connection.end_session after the results
// confirmed and not-necessary, and also without a confirmation (the confirmation limit is off, or the limits did not
// start); a failed confirmation keeps it.
func TestLoginClearsMark(t *testing.T) {
	for _, c := range []struct {
		conf *apiv1.DeviceConfirmation
		want bool
	}{{nil, true}, {&apiv1.DeviceConfirmation{Result: "confirmed"}, true},
		{&apiv1.DeviceConfirmation{Result: "not-necessary"}, true},
		{&apiv1.DeviceConfirmation{Result: "failed", Reason: "not-owner"}, false},
		{&apiv1.DeviceConfirmation{Result: "failed", Reason: "auth-time"}, false}} {
		if got := LoginClearsMark(c.conf); got != c.want {
			t.Errorf("%v: %v, want %v", c.conf, got, c.want)
		}
	}
}
