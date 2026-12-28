package gui

import (
	"html"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// TestIdleLimitsGUI (release 0.28, plan 35): the network defaults on the page Advanced, the limits of a user, and the
// confirmation of an idle service device on the page Devices (as admin device idle-defaults, user idle and device
// confirm-idle).
func TestIdleLimitsGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.idleService = true
	if body := e.req("GET", "/advanced", nil, nil).Body.String(); !strings.Contains(body, "<h2>Idle devices and network access</h2>") ||
		!strings.Contains(body, `action="/advanced/idle"`) {
		t.Error("the page Advanced has no form of the limits")
	}
	e.apply(e.req("POST", "/advanced/idle", url.Values{"idleuser": {"30d"}, "confirmuser": {"180d"}, "idleservice": {"off"},
		"confirmservice": {"off"}}, nil))
	if op := e.f.lastOp().GetSetNetworkIdle(); op.GetIdleUserMs() != 30*86400_000 || op.GetConfirmUserMs() != 180*86400_000 ||
		op.GetIdleServiceMs() != 0 {
		t.Fatalf("the network defaults: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/advanced/idle", url.Values{"idleuser": {"inherit"}}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
		t.Error("inherit for the network")
	}
	e.apply(e.req("POST", "/limits/usr_bob", url.Values{"idle": {"60d"}, "confirm": {""}, "name": {"bob"}}, nil))
	if op := e.f.lastOp().GetSetIdleLimit(); op.GetSubjectId() != "usr_bob" || op.GetIdleMs() != 60*86400_000 || op.GetConfirmMs() != -1 {
		t.Fatalf("the limits of a user: %v", e.f.lastOp())
	}
	// Plan 70 §10a: the device limit on the pages Advanced and Users, and the notice on the page Account.
	e.apply(e.req("POST", "/advanced/devicelimit", url.Values{"limit": {"30"}}, nil))
	if op := e.f.lastOp().GetSetDeviceLimit(); op.GetUserId() != "" || op.GetMax() != 30 {
		t.Fatalf("the device limit of the network: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/users/usr_bob/devicelimit", url.Values{"limit": {""}, "name": {"bob"}}, nil))
	if op := e.f.lastOp().GetSetDeviceLimit(); op.GetUserId() != "usr_bob" || op.GetMax() != -1 {
		t.Fatalf("the device limit of a user: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/advanced/devicelimit", url.Values{"limit": {"inherit"}}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
		t.Error("inherit for the device limit of the network")
	}
	for page, want := range map[string]string{"/advanced": `action="/advanced/devicelimit"`, "/users": "/devicelimit",
		"/account": "You have 17 of 20 permitted devices"} {
		if !strings.Contains(e.req("GET", page, nil, nil).Body.String(), want) {
			t.Errorf("the page %s has no %q", page, want)
		}
	}
	body := e.req("GET", "/devices", nil, nil).Body.String()
	for _, want := range []string{`>active</span> <span class="state-note">idle: no renewal for longer than 7 days`, `/devices/dev_srv/confirm-idle`,
		`action="/limits/dev_srv"`, "Effective: idle 7 days (profile)"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Devices has no %q", want)
		}
	}
	if strings.Contains(body, "/devices/dev_laptop/confirm-idle") {
		t.Error("a confirmation of a user device")
	}
	e.apply(e.req("POST", "/devices/dev_srv/confirm-idle", url.Values{}, nil))
	if op := e.f.lastOp().GetConfirmDevice(); op.GetDeviceId() != "dev_srv" {
		t.Fatalf("confirm-idle: %v", e.f.lastOp())
	}
}

// TestNetworkAccessGUI (plan 68 §4.1, §4.5, §4.6, §4.8): the limits of a group, the effective limits of a user, the
// state of the network access on This device with "Log in", and the confirmation and the renewal after a login.
func TestNetworkAccessGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/groups", nil, nil).Body.String()
	for _, want := range []string{"confirmation 8 h", `action="/limits/grp_dev"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Groups has no %q", want)
		}
	}
	e.apply(e.req("POST", "/limits/grp_dev", url.Values{"idle": {""}, "confirm": {"8h"}, "name": {"dev"}}, nil))
	if op := e.f.lastOp().GetSetIdleLimit(); op.GetSubjectId() != "grp_dev" || op.GetIdleMs() != -1 ||
		op.GetConfirmMs() != 8*3600_000 {
		t.Fatalf("the limits of a group: %v", e.f.lastOp())
	}
	if body := e.req("GET", "/users", nil, nil).Body.String(); !strings.Contains(body,
		"confirmation 8 h (group:dev)") {
		t.Error("the page Users has no effective limits")
	}

	now := e.f.now()
	e.f.status = func(st *localv1.GetStatusResponse) {
		st.ConfirmLimitMs, st.ConfirmLayer, st.OwnerLogin, st.UserDevice = 8*3600_000, "group:dev", "alice", true
		st.ConfirmDueMs = now.Add(time.Hour).UnixMilli()
	}
	body = e.req("GET", "/device", nil, nil).Body.String()
	for _, want := range []string{"Network access", "Log in to continue.", `href="/login?next=/device"`} {
		if !strings.Contains(body, want) {
			t.Errorf("This device has no %q", want)
		}
	}
	if body := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(body, "Log in to continue.") ||
		!strings.Contains(body, `href="/login?next=/device"`) {
		t.Error("the page Account has no network access")
	}
	e.f.status = nil
	if body := e.req("GET", "/device", nil, nil).Body.String(); strings.Contains(body, `href="/login?next=/device"`) {
		t.Error("This device offers a login without a limit")
	}

	e.f.session = false
	e.f.confirmation = &apiv1.DeviceConfirmation{Result: "confirmed", ConfirmLimitMs: 8 * 3600_000,
		ConfirmDueMs: now.Add(8 * time.Hour).UnixMilli()}
	w := e.req("POST", "/login", url.Values{"password": {"pw"}, "next": {"/device"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "Network+access+until") &&
		!strings.Contains(loc, "Network%20access%20until") {
		t.Errorf("the login has no confirmation: %q", loc)
	}
	if !e.f.called("renew-now") {
		t.Error("the login did not renew at once")
	}
}

// TestLoginWithoutConfirmationGUI (S-550): a login whose answer has no confirmation (the confirmation limit is off)
// lets the agent renew at once (it removes the mark of connection.end_session), without a text of the network access.
func TestLoginWithoutConfirmationGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = false
	e.f.confirmation = nil
	w := e.req("POST", "/login", url.Values{"password": {"pw"}, "next": {"/device"}}, nil)
	if loc := w.Header().Get("Location"); strings.Contains(loc, "renews") {
		t.Errorf("a text of the renewal without a confirmation: %q", loc)
	}
	if !e.f.called("renew-now") {
		t.Error("the login without a confirmation did not call RenewNow")
	}
}

// TestLoginFailedConfirmationGUI (gallery review H1): a failed confirmation of this device after a login is a
// warning apart from the green notice "Logged in.".
func TestLoginFailedConfirmationGUI(t *testing.T) {
	for _, reason := range []string{"no-quorum", "auth-time", "not-owner", "refused"} {
		e := newEnv(t)
		e.login()
		e.f.session = false
		e.f.confirmation = &apiv1.DeviceConfirmation{Result: "failed", Reason: reason, ConfirmLimitMs: 8 * 3600_000}
		w := e.req("POST", "/login", url.Values{"password": {"pw"}, "next": {"/device"}}, nil)
		u, _ := url.Parse(w.Header().Get("Location"))
		want := admin.ConfirmationText(e.f.confirmation, time.Now(), false)
		if u.Query().Get("notice") != "Logged in." || u.Query().Get("warn") != want {
			t.Errorf("%s: %q", reason, u)
		}
		e.f.session = true
		body := e.req("GET", u.RequestURI(), nil, nil).Body.String()
		if !strings.Contains(body, `<p class="warn" role="status">`+html.EscapeString(want)) ||
			strings.Contains(body, `<p class="notice" role="status">Logged in. `) {
			t.Errorf("%s: the failure is not a warning", reason)
		}
	}
}

// TestAccessStylesGUI (gallery review M1, M2, M3): the state of the network access is a block in the style of its
// state (information, warning, ended: the error style), and the connection after the end is not a green
// "connected".
func TestAccessStylesGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	now := e.f.now()
	for _, c := range []struct {
		due   time.Duration
		class string
	}{{7 * time.Hour, "info"}, {time.Hour, "warn"}, {-time.Hour, "error"}} {
		e.f.status = func(st *localv1.GetStatusResponse) {
			st.ConfirmLimitMs, st.OwnerLogin, st.UserDevice = 8*3600_000, "alice", true
			st.ConfirmDueMs = now.Add(c.due).UnixMilli()
		}
		body := e.req("GET", "/device", nil, nil).Body.String()
		if !strings.Contains(body, `<p class="access `+c.class+`">Network access`) {
			t.Errorf("%s: This device has no block of the network access in its style", c.class)
		}
		ok := strings.Contains(body, `<span class="badge b-ok">connected</span>`)
		bootstrap := strings.Contains(body, `<span class="badge b-warn">connected</span> <span class="state-note">server nodes only</span>`)
		if ended := c.class == "error"; ok == ended || bootstrap != ended {
			t.Errorf("%s: the connection badge: ok %v, server nodes only %v", c.class, ok, bootstrap)
		}
		if c.class == "info" {
			continue
		}
		if body := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(body,
			`<p class="access `+c.class+`">Network access`) {
			t.Errorf("%s: Account has no block of the network access in its style", c.class)
		}
	}
}

// TestUsersLimitsAndPeersAfterLoginGUI (gallery review M5, M6): the list Users has the column Limits with the
// effective limits; a login that confirmed this device offers "Renew all my peers" on the page WireGuard, as the CLI
// does.
func TestUsersLimitsAndPeersAfterLoginGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/users", nil, nil).Body.String()
	if !strings.Contains(body, `<th scope="col">Limits</th>`) || !strings.Contains(body, "<td>idle ") {
		t.Error("the list Users has no column Limits")
	}
	// The column has the short form (the page is narrow at 1024 px); the row panel has the layers.
	if !strings.Contains(body, "<td>idle 30 days, confirmation 8 h</td>") ||
		!strings.Contains(body, "idle 30 days (network), confirmation 8 h (group:dev)") {
		t.Error("the column Limits has no short form, or the panel has no layers")
	}

	now := e.f.now()
	e.f.session = false
	e.f.wgAccessEndMs = now.Add(8 * time.Hour).UnixMilli()
	e.f.confirmation = &apiv1.DeviceConfirmation{Result: "confirmed", ConfirmLimitMs: 8 * 3600_000,
		ConfirmDueMs: now.Add(8 * time.Hour).UnixMilli()}
	w := e.req("POST", "/login", url.Values{"password": {"pw"}, "next": {"/device"}}, nil)
	u, _ := url.Parse(w.Header().Get("Location"))
	if u.Query().Get("peers") != "1" {
		t.Fatalf("the login does not offer the renewal of the peers: %q", u)
	}
	e.f.session = true
	body = e.req("GET", u.RequestURI(), nil, nil).Body.String()
	if !strings.Contains(body, "1 of your WireGuard peers ends with the network access") ||
		!strings.Contains(body, `href="/wireguard"`) {
		t.Error("the page has no link to \"Renew all my peers\"")
	}
}

// TestReviewLocalTimesGUI (the gallery review M7): the review shows the UTC times of the warnings of the state
// machine in the local time.
func TestReviewLocalTimesGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.warnings = []string{"3 devices of 2 users are over this limit: their network access ends at 2026-12-26 " +
		"23:30 UTC unless the users log in."}
	w := e.req("POST", "/limits/grp_dev", url.Values{"idle": {""}, "confirm": {"8h"}, "name": {"dev"}}, nil)
	body := e.req("GET", w.Header().Get("Location"), nil, nil).Body.String()
	local := time.Date(2026, 12, 26, 23, 30, 0, 0, time.UTC).Local().Format("2006-01-02 15:04")
	if !strings.Contains(body, "network access ends at "+local+" unless") || strings.Contains(body, " UTC unless") {
		t.Error("the review does not show the local time")
	}
}

// TestLimitFormsGUI (the gallery review L5, L6): the fields of a group show a limit in the format of the column
// Limits, and the limit form of a profile or a service device does not talk about the users.
func TestLimitFormsGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.idleService = true
	body := e.req("GET", "/groups", nil, nil).Body.String()
	if !strings.Contains(body, "<dd>8 h</dd>") || strings.Contains(body, "<dd>8h</dd>") {
		t.Error("the fields of the group dev do not show the confirmation limit as 8 h")
	}
	if !strings.Contains(body, "the users see the end of their network access") {
		t.Error("the limit form of a group has no text for the users")
	}
	body = e.req("GET", "/profiles", nil, nil).Body.String()
	if strings.Contains(body, "the users see the end of their network access") ||
		!strings.Contains(body, "an admin confirms the service devices") {
		t.Error("the limit form of a profile talks about the users")
	}
}
