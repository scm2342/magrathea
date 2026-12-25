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
	id := e.s.addReview(&review{title: "Remove the device x", back: "/devices?q=lap", effects: &apiv1.Effects{}})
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

	id = e.s.addReview(&review{title: "Remove the device x", back: "/devices?q=lap", effects: &apiv1.Effects{}})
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
