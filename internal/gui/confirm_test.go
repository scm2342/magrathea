package gui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// insideConfirm: the text is inside a confirmation step (details class="confirm") of the page.
func insideConfirm(body, text string) bool {
	i := strings.Index(body, text)
	if i < 0 {
		return false
	}
	return strings.LastIndex(body[:i], `<details class="confirm">`) > strings.LastIndex(body[:i], "</details>")
}

// GUI-16 (plan 67 B23, checklist rule 6 of plan 53): a local action that deletes asks first, and names the object
// and the effect.
func TestLocalDeletesAsk(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.passkeys = []*apiv1.OwnCredential{{Id: "crd_pk", Type: "webauthn", Name: "yubikey"}}
	for _, c := range []struct{ page, button, effect string }{
		{"/account", "Remove the passkey yubikey</button>", "it can not log in"},
		{"/device/settings", "Reset all my values</button>", "the values of the network apply"},
		{"/device/services", "Remove the service dev</button>", "leaves the network"},
		{"/device/services", "Stop all services</button>", "lose the connection"},
	} {
		b := e.req("GET", c.page, nil, nil).Body.String()
		if !insideConfirm(b, c.button) || !insideConfirm(b, c.effect) {
			t.Errorf("%s: %q or %q is not in a confirmation step", c.page, c.button, c.effect)
		}
	}
}

// Question 581 (plan 67 B23, checklist rule 6 of plan 53): an own critical change that no second approver and no
// step-up question confirm needs the name of its object typed; four-eyes or a step-up replaces it.
func TestCriticalChangeNeedsTypedName(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.risk = apiv1.RiskClass_RISK_CLASS_CRITICAL
	e.f.stepUp = e.now.Add(10 * time.Minute) // a valid step-up: no step-up question on the review
	loc := e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, `name="confirm"`) ||
		!strings.Contains(b, "<strong>laptop</strong>") {
		t.Fatalf("the review asks for no name:\n%s", b)
	}
	w := e.req("POST", loc, url.Values{"action": {"apply"}, "confirm": {"lap"}}, nil)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Type the name laptop") || e.f.called("submit") {
		t.Fatalf("a wrong name: %d submit=%v", w.Code, e.f.called("submit"))
	}
	if w = e.req("POST", loc, url.Values{"action": {"apply"}, "confirm": {"laptop"}}, nil); w.Code != http.StatusSeeOther ||
		!e.f.called("submit") {
		t.Fatalf("the right name: %d %s", w.Code, w.Body)
	}

	// A change without an object names the network.
	loc = e.req("POST", "/advanced/unmanaged/gate", url.Values{"max": {"30d"}}, nil).Header().Get("Location")
	if !strings.HasPrefix(loc, "/review/") {
		t.Fatalf("no review of the gate: %s", loc)
	}
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, "<strong>home</strong>") {
		t.Errorf("the review of a network setting does not ask for the name of the network")
	}

	// Four-eyes replaces the name.
	e.f.approvers = 1
	loc = e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); strings.Contains(b, `name="confirm"`) {
		t.Error("four-eyes and the typed name")
	}
	// The step-up question replaces the name.
	e.f.approvers, e.f.stepUp = 0, time.Time{}
	loc = e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); strings.Contains(b, `name="confirm"`) || !strings.Contains(b, `name="password"`) {
		t.Error("the step-up and the typed name")
	}
	// Not for a change below critical.
	e.f.risk, e.f.stepUp = apiv1.RiskClass_RISK_CLASS_HIGH, e.now.Add(10*time.Minute)
	loc = e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	if b := e.req("GET", loc, nil, nil).Body.String(); strings.Contains(b, `name="confirm"`) {
		t.Error("a high change asks for the name")
	}
}
