package admin

// The result of the confirmation of this device by a login (plan 68 §4.3, ADR-0099) for the frontends.

import (
	"fmt"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// confirmEvery is the time of the server node in which a second login does not start the network access again:
// min(1 hour, limit / 8) (internal/server).
func confirmEvery(limit time.Duration) time.Duration {
	if limit <= 0 {
		return time.Hour
	}
	return min(time.Hour, limit/8)
}

// ConfirmationText is the text of the result of the confirmation of a login ("": no result). now formats the times (its
// time zone). deviceFlow: the login used the device grant (the text then names the browser flow on this device).
func ConfirmationText(c *apiv1.DeviceConfirmation, now time.Time, deviceFlow bool) string {
	if c == nil || c.GetResult() == "" {
		return ""
	}
	limit := time.Duration(c.GetConfirmLimitMs()) * time.Millisecond
	switch c.GetResult() {
	case "confirmed":
		if limit > 0 && limit <= statemodel.ShortLimit {
			return "Network access until " + devclient.AccessTime(c.GetConfirmDueMs(), now) + "."
		}
		return "This device is confirmed until " + time.UnixMilli(c.GetConfirmDueMs()).In(now.Location()).
			Format("2006-01-02") + "."
	case "not-necessary":
		return "The network access did not change (it started less than " + DurationText(confirmEvery(limit)) + " ago)."
	}
	switch c.GetReason() {
	case "no-quorum":
		return "The server nodes can not start your network access now (no quorum). Try again later."
	case "auth-time":
		if deviceFlow {
			return "Your identity provider did not ask for your login again. Log in with the browser on this device " +
				"(magrathea login -idp <name>, without -device)."
		}
		return "Your identity provider did not ask for your login again. Tell your admin."
	case "not-owner":
		return "This device belongs to another user: its network access did not change."
	}
	return "The server nodes did not start the network access of this device."
}

// RenewAfterLogin reports whether the frontend calls RenewNow of the agent after the login (plan 68 §4.6): the result
// confirmed or not-necessary.
func RenewAfterLogin(c *apiv1.DeviceConfirmation) bool {
	return c.GetResult() == "confirmed" || c.GetResult() == "not-necessary"
}

// RenewedAfterLogin reports whether the agent renewed the network access after a login with the result c (plan 68
// §4.6): an operational certificate is in use, no refusal and no mark, and after a confirmation the agent has its due
// time (else the old certificate of the last network access is still in use). The agent has the limit of c too: a new
// limit (for example of a group) with the result not-necessary comes to the agent only with its renewal.
func RenewedAfterLogin(st *localv1.GetStatusResponse, c *apiv1.DeviceConfirmation, now time.Time) bool {
	if !devclient.OperationalInUse(st, now) || st.GetRenewalRefused() != "" || st.GetAccessEndedMs() != 0 {
		return false
	}
	if c.GetConfirmLimitMs() > 0 && st.GetConfirmLimitMs() != c.GetConfirmLimitMs() {
		return false
	}
	return c.GetResult() != "confirmed" || st.GetConfirmDueMs() >= c.GetConfirmDueMs()
}

// FreshIdpLogin reports whether the IdP did not ask for the login again (failed: auth-time): the frontend starts the
// browser flow once more with prompt=login (plan 68 §4.3, USE-11).
func FreshIdpLogin(c *apiv1.DeviceConfirmation) bool {
	return c.GetResult() == "failed" && c.GetReason() == "auth-time"
}

// PeersLoginText is the line of a login about the WireGuard peers of the user login that end with the network access
// (plan 68 §4.7, question 604): the login offers "Renew all my peers". "": none.
func PeersLoginText(v *apiv1.ListWireGuardResponse, login string) string {
	return PeersRenewText(PeersToRenew(v, login), "magrathea wireguard renew -all, or \"Renew all my peers\"")
}

// PeersToRenew is the number of the WireGuard peers of the user login that end with the network access.
func PeersToRenew(v *apiv1.ListWireGuardResponse, login string) int {
	n := 0
	for _, p := range v.GetPeers() {
		if p.GetOwnerLogin() == login && login != "" && p.GetAccessEndMs() > 0 &&
			(p.GetState() == "active" || p.GetState() == "access-ended") {
			n++
		}
	}
	return n
}

// PeersRenewText is the line about n WireGuard peers that end with the network access; how is the action of the
// frontend. "": none.
func PeersRenewText(n int, how string) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "1 of your WireGuard peers ends with the network access: renew it (" + how + ")."
	}
	return fmt.Sprintf("%d of your WireGuard peers end with the network access: renew them (%s).", n, how)
}

// IdpAuthTimeText is whether the IdP sent auth_time in the last IdP logins of its users (plan 68 §4.3, SEC-15). "": no
// login after release 0.55.
func IdpAuthTimeText(i *apiv1.Idp) string {
	without, with := i.GetLoginsWithoutAuthTime(), i.GetLoginsWithAuthTime()
	switch {
	case without > 0:
		return fmt.Sprintf("no auth_time in the last login of %d of %d users: they can not start a network access "+
			"with a confirmation limit of 24 hours or shorter", without, without+with)
	case with > 0:
		return fmt.Sprintf("sent in the last login of %d users", with)
	}
	return ""
}
