package mobile

// The network access of the phone (plan 68 sections 4.5 and 4.6, ADR-0099): its state for the Home card and the notifications,
// and the result of the confirmation after a login. The texts say "network access", never "session" (question 598).

import (
	"encoding/json"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/devclient"
	"google.golang.org/protobuf/encoding/protojson"
)

// networkAccess is the JSON of NetworkAccess.
type networkAccess struct {
	State string `json:"state,omitempty"` // information, warning, ended; empty: nothing to show
	Short bool   `json:"short,omitempty"` // a confirmation limit of 24 hours or shorter
	DueMs int64  `json:"dueMs,omitempty"` // the end of the network access: the app formats it in the local time
	Text  string `json:"text,omitempty"`  // the text in the time zone of SetTimeZone
	Login bool   `json:"login,omitempty"` // show the action "Log in" (a full login confirms the device)
}

// NetworkAccess returns the network access of this phone for a status (the JSON of Status): the JSON
// {"state","short","dueMs","text","login"}. The state is information (a short limit: the end), warning (the last
// quarter of the limit, at most 14 days before the due time) or ended; empty: nothing to show. The app shows "Log in"
// with login, also while the login session is valid (plan 68 section 4.8).
func NetworkAccess(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return "{}"
	}
	a := devclient.AccessOf(st, time.Now(), "")
	a.Text = appLines([]string{a.Text}, " (magrathea admin device confirm-idle)")
	b, _ := json.Marshal(networkAccess{State: a.State, Short: a.Short, DueMs: a.DueMs, Text: a.Text, Login: a.Login})
	return string(b)
}

// LoginResult returns the result of the confirmation of this phone at the last login (Login, LoginIdp), for example
// "Network access until 17:30."; empty: no text (a network before the limits of plan 68).
func (c *Core) LoginResult() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loginResult
}

// LoginRenews reports whether the agent renews after the last login (the result confirmed or not-necessary): the app
// shows "Renewing the network access ..." until the network access is not in the warning or ended (plan 68 section 4.6).
func (c *Core) LoginRenews() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loginRenews
}

// afterLogin keeps the result of the confirmation, and after a confirmation (or a login without a confirmation, S-550)
// it removes the mark of connection.end_session and lets the agent renew at once (plan 68 section 4.6).
func (c *Core) afterLogin(cl *admin.Client) {
	conf := cl.Confirmation
	text := admin.ConfirmationText(conf, time.Now(), false)
	c.mu.Lock()
	c.loginResult, c.loginRenews = text, admin.RenewAfterLogin(conf)
	a := c.a
	c.mu.Unlock()
	if !devclient.LoginClearsMark(conf) { // S-550: also without a confirmation
		return
	}
	if _, err := agent.ClearAccessMark(c.dir); err != nil {
		c.log.Warn("the mark of connection.end_session", "error", err)
	}
	if a != nil {
		a.RenewNow()
	}
}

// DisconnectNote returns the sentence for the question before "Disconnect" for a status (the JSON of Status): with
// connection.end_session and a confirmation limit of 24 hours or shorter, "You must log in at the next connect.";
// empty: none (plan 68 section 4.6).
func DisconnectNote(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	return devclient.DisconnectNote(st)
}
