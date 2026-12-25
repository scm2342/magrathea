package gui

import (
	"strings"
	"testing"
	"time"
)

// TestStartAndDashboard (design option B): the start page is the dashboard for the roles that can read the network,
// else "This device"; the dashboard shows the waiting work, the warnings of the server nodes and the counts; the
// navigation has the groups with the current page marked.
func TestStartAndDashboard(t *testing.T) {
	e := newEnv(t)
	e.login()
	if w := e.req("GET", "/", nil, nil); w.Header().Get("Location") != "/device" {
		t.Fatalf("without a session: %d %s", w.Code, w.Header().Get("Location"))
	}
	e.f.session, e.f.roles = true, []string{}
	if w := e.req("GET", "/", nil, nil); w.Header().Get("Location") != "/device" {
		t.Fatalf("without a role: %s", w.Header().Get("Location"))
	}
	if w := e.req("GET", "/dashboard", nil, nil); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/device") {
		t.Fatalf("the dashboard without a role: %d %s", w.Code, w.Header().Get("Location"))
	}
	e.f.roles = []string{"viewer"}
	if w := e.req("GET", "/start", nil, nil); w.Header().Get("Location") != "/dashboard" {
		t.Fatalf("a viewer after the start: %s", w.Header().Get("Location"))
	}
	if w := e.req("GET", "/", nil, nil); w.Header().Get("Location") != "/dashboard" {
		t.Fatalf("a viewer: %s", w.Header().Get("Location"))
	}
	b := e.req("GET", "/dashboard", nil, nil).Body.String()
	for _, want := range []string{"Pending work", "Device <strong>phone</strong>", "verification code 4711",
		"Proposal <strong>chg_1</strong>", `class="badge risk-high"`, "claude, not verified", "2 voters: no fault tolerance",
		"1 waiting device", "1 proposal waits for you", `href="/dashboard" aria-current="page"`, ">People</h2>",
		">Security</h2>", `<a class="skip" href="#main">`} {
		if !strings.Contains(b, want) {
			t.Errorf("the dashboard has no %q", want)
		}
	}
	// The header: the count of the work also on a page without the lists, the session and the step-up.
	b = e.req("GET", "/topology", nil, nil).Body.String()
	for _, want := range []string{"1 waiting device", "session until", "no step-up", `href="/topology" aria-current="page"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the topology has no %q", want)
		}
	}
	if strings.Contains(b, " style=") || strings.Contains(b, "<script>") {
		t.Error("an inline style or script")
	}
}

// TestDashboardLocalTime (plan 67 B10, GUI-18): the dashboard shows the local time, as each other page.
func TestDashboardLocalTime(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/dashboard", nil, nil).Body.String()
	if want := time.UnixMilli(1).Local().Format(time.DateTime); !strings.Contains(body, "active after "+want) ||
		strings.Contains(body, "T00:00:00Z") {
		t.Errorf("the dashboard has no local time %q", want)
	}
}

// TestDashboardLinksAndPlurals (GUI review 0.54, R1 M3, M4, L3): the tile of the waiting devices opens the filtered
// device list, the Review of a proposal opens its review on the page Changes, the texts have the correct plural, and
// a device without a risk class has no "waits" badge in the column Risk.
func TestDashboardLinksAndPlurals(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/dashboard", nil, nil).Body.String()
	for _, want := range []string{`href="/devices?state=waiting"`, `href="/changes?open=chg_1#change-chg_1"`,
		"waits for you (1 open)", "(1 waits for you)", "waits for an approval (pending)"} {
		if !strings.Contains(b, want) {
			t.Errorf("the dashboard has no %q", want)
		}
	}
	for _, bad := range []string{">wait for you", "(1 wait for you)", `<span class="badge b-warn">waits</span>`, "pending; owner"} {
		if strings.Contains(b, bad) {
			t.Errorf("the dashboard has %q", bad)
		}
	}
	b = e.req("GET", "/changes?open=chg_1", nil, nil).Body.String()
	if !strings.Contains(b, `<tr id="change-chg_1">`) || !strings.Contains(b, `<details open><summary>Review`) {
		t.Error("the change chg_1 is not open")
	}
}
