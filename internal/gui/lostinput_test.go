package gui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// GUI-12 (plan 67 B12): a refused login gives the typed login back to the form, so that the user does not type it
// again after a wrong code.
func TestLoginRefusedKeepsUser(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.loginErr = errors.New("wrong password or code")
	w := e.req("POST", "/login", url.Values{"user": {" bob "}, "password": {"pw"}, "code": {"123456"}}, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("failed login: %d", w.Code)
	}
	if b := w.Body.String(); !strings.Contains(b, `name="user" value="bob"`) {
		t.Errorf("the refused login does not keep the user:\n%s", b)
	}
	w = e.req("POST", "/login", url.Values{"user": {`"><b>x`}, "password": {"pw"}, "code": {"123456"}}, nil)
	if strings.Contains(w.Body.String(), `"><b>x`) {
		t.Error("the login is not escaped")
	}
}

// GUI-19 (plan 67 B12): "Cancel" of a review is a neutral notice, not a red error; an expired review goes back to
// the page of the action and names the next step.
func TestReviewCancelAndExpiry(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	id := e.s.addReview(nil, &review{title: "Remove the device x", back: "/devices?q=lap", effects: &apiv1.Effects{}})
	w := e.req("POST", "/review/"+id, url.Values{"action": {"cancel"}}, nil)
	u, _ := url.Parse(w.Header().Get("Location"))
	if u.Path != "/devices" || u.Query().Get("q") != "lap" || u.Query().Get("error") != "" ||
		!strings.Contains(u.Query().Get("info"), "nothing changed") {
		t.Fatalf("cancel: %s", w.Header().Get("Location"))
	}
	if b := e.req("GET", u.String(), nil, nil).Body.String(); !strings.Contains(b, `class="info" role="status">Cancelled`) ||
		strings.Contains(b, `role="alert"`) {
		t.Errorf("the page after a cancel has no neutral notice:\n%s", b)
	}

	id = e.s.addReview(nil, &review{title: "Remove the device x", back: "/devices?q=lap", effects: &apiv1.Effects{}})
	b := e.req("GET", "/review/"+id, nil, nil).Body.String()
	if !strings.Contains(b, `name="back" value="/devices?q=lap"`) {
		t.Fatalf("the review form does not carry back:\n%s", b)
	}
	e.now = e.now.Add(reviewLife + time.Minute)
	w = e.req("POST", "/review/"+id, url.Values{"action": {"apply"}, "back": {"/devices?q=lap"}}, nil)
	u, _ = url.Parse(w.Header().Get("Location"))
	if u.Path != "/devices" || u.Query().Get("q") != "lap" || !strings.Contains(u.Query().Get("error"), "Start the action again") {
		t.Fatalf("expired review: %s", w.Header().Get("Location"))
	}
	w = e.req("POST", "/review/"+id, url.Values{"action": {"apply"}, "back": {"//evil.example"}}, nil)
	if u, _ = url.Parse(w.Header().Get("Location")); u.Path != "/device" {
		t.Fatalf("expired review with a foreign back: %s", w.Header().Get("Location"))
	}
	w = e.req("GET", "/review/"+id+"?back=/users", nil, nil)
	if u, _ = url.Parse(w.Header().Get("Location")); u.Path != "/users" || !strings.Contains(u.Query().Get("error"), "Start the action again") {
		t.Fatalf("expired review (GET): %s", w.Header().Get("Location"))
	}
}

// GUI-10 (plan 67 B12): the message after the stop names the step of the host (the tray, the app), and a check of a
// page with new input counts as a use, so that a long edit does not end in the idle stop.
func TestStopHintOfHost(t *testing.T) {
	e := newEnv(t)
	e.login()
	if b := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(b, `data-stopped="start magrathea gui again for a new link"`) {
		t.Errorf("the default text of the stop is not on the page")
	}
	e = newEnvWith(t, func(o *Options) { o.StopHint = `open the GUI again with "Open Magrathea" in the tray` })
	e.login()
	if b := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(b,
		`data-stopped="open the GUI again with &#34;Open Magrathea&#34; in the tray"`) {
		t.Errorf("the text of the host is not on the page")
	}
}

func TestAliveWithInputIsAUse(t *testing.T) {
	e := newEnv(t)
	e.login()
	before := e.s.lastAccess.Load()
	e.now = e.now.Add(time.Hour)
	e.req("GET", "/alive", nil, nil)
	if e.s.lastAccess.Load() != before {
		t.Fatal("the check of a page without input counts as a use")
	}
	e.req("GET", "/alive?input=1", nil, nil)
	if e.s.lastAccess.Load() != e.now.UnixMilli() {
		t.Error("the check of a page with new input does not count as a use")
	}
}

// GUI-07 (plan 67 B12): an action from a filtered list goes back to the same filtered list: after a refused form,
// after a review and after a cancel. Only the parameters of the filter come back, and only from a page of this GUI.
func TestActionKeepsListFilter(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	ref := map[string]string{"Referer": "http://" + e.host + e.s.prefix + "devices?q=lap&state=all&notice=x"}
	check := func(what, loc string) {
		t.Helper()
		u, _ := url.Parse(loc)
		if u.Path != "/devices" || u.Query().Get("q") != "lap" || u.Query().Get("state") != "all" || u.Query().Has("notice") &&
			u.Query().Get("notice") == "x" {
			t.Errorf("%s: %s", what, loc)
		}
	}
	// A refused form.
	w := e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {""}}, ref)
	check("a refused form", w.Header().Get("Location"))
	// A review, then the apply and the cancel.
	w = e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {"laptop2"}}, ref)
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "/review/") {
		t.Fatalf("no review: %s", loc)
	}
	w = e.req("POST", loc, url.Values{"action": {"apply"}}, nil)
	check("after the review", w.Header().Get("Location"))
	loc = e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {"laptop3"}}, ref).Header().Get("Location")
	check("after a cancel", e.req("POST", loc, url.Values{"action": {"cancel"}}, nil).Header().Get("Location"))

	// Users: the removed users and the filter.
	refU := map[string]string{"Referer": "http://" + e.host + e.s.prefix + "users?q=bo&removed=on"}
	w = e.req("POST", "/users/bob/role", url.Values{"role": {"nonsense"}}, refU)
	if u, _ := url.Parse(w.Header().Get("Location")); u.Path != "/users" || u.Query().Get("q") != "bo" ||
		u.Query().Get("removed") != "on" {
		t.Errorf("users: %s", w.Header().Get("Location"))
	}

	// Another host, or another page: no filter.
	for _, r := range []string{"http://evil.example" + e.s.prefix + "devices?q=lap", "http://" + e.host + e.s.prefix + "users?q=lap"} {
		w = e.req("POST", "/devices/dev_laptop/rename", url.Values{"name": {""}}, map[string]string{"Referer": r})
		if u, _ := url.Parse(w.Header().Get("Location")); u.Query().Has("q") {
			t.Errorf("the filter of %s: %s", r, w.Header().Get("Location"))
		}
	}
}
