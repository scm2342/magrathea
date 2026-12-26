package devclient

// The network access of this device for the frontends (plan 68 §4.5, ADR-0099): the three states from the due time and
// the confirmation limit, and their texts. The texts for users say "network access", never "session" (question 598).

import (
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// The states of the network access (plan 68 §4.5).
const (
	AccessInfo    = "information" // a short limit before the warning: the end as information
	AccessWarning = "warning"     // from the warning time before the due time
	AccessEnded   = "ended"       // after the due time, after a refusal, or after a disconnect with connection.end_session
)

// noAnswerGrace: the renewal tries of the agent after the end of the network access fail for this time before the text
// says that no server node answers (S-556: after a wake-up the network of the host can need some time).
const noAnswerGrace = 2 * time.Minute

// Access is the state of the network access of this device for a frontend.
type Access struct {
	State string // AccessInfo, AccessWarning, AccessEnded; "": nothing to show
	Short bool   // a user device with a confirmation limit of 24 hours or shorter
	DueMs int64  // the end of the network access (the due time of the confirmation; 0: none)
	Text  string // the text for the user
	// Login: show the action "Log in" (a full login with the credentials confirms the device, plan 68 §4.8).
	Login bool
}

// AccessOf computes the state of the network access at now (the time zone of now formats the times: the local time
// in the frontends, UTC in MCP). viewer is the login of the user of the frontend ("": not known; the texts then
// address the owner).
func AccessOf(st *localv1.GetStatusResponse, now time.Time, viewer string) Access {
	limit := time.Duration(st.GetConfirmLimitMs()) * time.Millisecond
	a := Access{DueMs: st.GetConfirmDueMs(), Short: st.GetUserDevice() && limit > 0 && limit <= statemodel.ShortLimit}
	owner := st.GetOwnerLogin()
	other := st.GetUserDevice() && viewer != "" && owner != "" && viewer != owner
	at := AccessTime(a.DueMs, now)
	if st.GetRefusedReason() == "idle" || st.GetRefusedReason() == "" && st.GetRenewalRefused() != "" &&
		(a.DueMs == 0 || now.UnixMilli() < a.DueMs) {
		// The idle limit (plan 35), or a refusal of an agent before release 0.55 (no reason): the text of the node.
		a.State, a.Text = AccessEnded, "The server nodes refuse new certificates: "+st.GetRenewalRefused()+"."
		switch {
		case !st.GetUserDevice():
			a.Text += " An admin must confirm this device (magrathea admin device confirm-idle)."
		case other:
			a.Text += " Its owner " + owner + " must log in on it."
		default:
			a.Text, a.Login = a.Text+" Log in on this device to connect again.", true
		}
		return a
	}
	ended := a.DueMs > 0 && now.UnixMilli() >= a.DueMs
	switch {
	case st.GetAccessEndedMs() > 0 && st.GetUserDevice():
		a.State = AccessEnded
		switch {
		case other:
			a.Text = "The network access of this device ended at a disconnect. Its owner " + owner + " must log in on it."
		case st.GetDisconnectedMs() > 0:
			// The gallery review M4: a login does not connect, and while the device is disconnected the agent
			// does not contact the network: first the connect, then the login.
			a.Text = "Network access ended at the disconnect. Connect, then log in on this device to start it again."
		default:
			a.Text, a.Login = "Network access ended at the disconnect. Log in to start it again.", true
		}
		return a
	case a.DueMs == 0:
		return a
	case !st.GetUserDevice():
		if ended || now.Add(statemodel.IdleWarning).UnixMilli() >= a.DueMs {
			a.State = AccessWarning
			if ended {
				a.State = AccessEnded
			}
			a.Text = "Confirmation due on " + time.UnixMilli(a.DueMs).In(now.Location()).Format("2006-01-02") +
				": an admin must confirm this device (magrathea admin device confirm-idle)."
		}
		return a
	case ended:
		a.State = AccessEnded
		switch {
		case other:
			a.Text = "The network access of this device ended. Its owner " + owner + " must log in on it."
		case st.GetDisconnectedMs() == 0 && st.GetRefusedMs() < a.DueMs && st.GetRenewFailedMs() >= a.DueMs &&
			now.After(time.UnixMilli(st.GetRenewFailedMs()).Add(noAnswerGrace)):
			// USE-21: the agent asked after the end, and no server node answers since then (S-556: only after a
			// failed try, not before the first try), so a login can not work now.
			a.Text = "Network access ended, and no server node answers. You can not log in now. Tell your admin."
		default:
			a.Text, a.Login = "Network access ended. Log in to connect again.", true
		}
		return a
	}
	warning := statemodel.IdleWarning
	if limit > 0 {
		warning = statemodel.WarningTime(limit)
	}
	inWarning := now.Add(warning).UnixMilli() >= a.DueMs
	switch {
	case !a.Short && !inWarning:
		return a
	case !a.Short:
		a.State = AccessWarning
		date := time.UnixMilli(a.DueMs).In(now.Location()).Format("2006-01-02")
		if other {
			a.Text = "The confirmation of this device is due on " + date + ". Its owner " + owner + " must log in on it."
		} else {
			a.Text, a.Login = "Confirmation due on "+date+". Log in on this device before this date.", true
		}
	case other:
		a.State = AccessInfo
		if inWarning {
			a.State = AccessWarning
		}
		a.Text = "The network access of this device ends at " + at + ". Its owner " + owner + " must log in on it."
	case inWarning:
		a.State, a.Text, a.Login = AccessWarning, "Network access until "+at+". Log in to continue.", true
	default:
		a.State, a.Text = AccessInfo, "Network access until "+at
	}
	return a
}

// AccessTime is a time of the network access: the time of day today ("17:30"), "tomorrow 02:30", else the date and
// the time, in the time zone of now.
func AccessTime(ms int64, now time.Time) string {
	t := time.UnixMilli(ms).In(now.Location())
	y, m, d := now.Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	switch {
	case !t.Before(today) && t.Before(today.AddDate(0, 0, 1)):
		return t.Format("15:04")
	case !t.Before(today.AddDate(0, 0, 1)) && t.Before(today.AddDate(0, 0, 2)):
		return "tomorrow " + t.Format("15:04")
	}
	return t.Format("2006-01-02 15:04")
}

// DisconnectNote is the sentence of the confirmation of a disconnect (plan 68 §4.6): with connection.end_session and
// a short limit the next connect needs a login. "": none.
func DisconnectNote(st *localv1.GetStatusResponse) string {
	limit := time.Duration(st.GetConfirmLimitMs()) * time.Millisecond
	if st.GetEndSession() && st.GetUserDevice() && limit > 0 && limit <= statemodel.ShortLimit {
		return "You must log in at the next connect."
	}
	return ""
}

// LoginClearsMark reports whether a login on this device with the confirmation c ends the mark of
// connection.end_session (the frontends call RenewNow of the agent; the Android core removes the mark): the results
// confirmed and not-necessary, and a login without a confirmation (nil: the device has no confirmation limit, or the
// limits did not start; S-550). A failed confirmation keeps the mark.
func LoginClearsMark(c *apiv1.DeviceConfirmation) bool {
	return c == nil || c.GetResult() == "confirmed" || c.GetResult() == "not-necessary"
}
