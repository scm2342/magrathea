package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestReadOnlyDevice (release 0.27, bug report of 2026-12-01): a login on a device of another user can only read.
// The pages say so, the forms that make a change set are hidden, the forms of the session and of this device stay,
// and a change goes back with the reason (no review).
func TestReadOnlyDevice(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.readOnly = "this device belongs to bob: a change of alice needs an active device of alice"
	body := e.req("GET", "/devices", nil, nil).Body.String()
	if !strings.Contains(body, "<strong>Read only.</strong> this device belongs to bob") ||
		!strings.Contains(body, `<main id="main" tabindex="-1" class="readonly"`) {
		t.Errorf("the devices page has no read-only note: %s", body)
	}
	if body := e.req("GET", "/account", nil, nil).Body.String(); !strings.Contains(body, `action="/account/step-up" class="form local"`) {
		t.Errorf("the step-up form is not local: %s", body)
	}
	w := e.req("POST", "/groups", url.Values{"name": {"kiosks"}}, nil)
	if loc := w.Header().Get("Location"); strings.HasPrefix(loc, "/review/") || !strings.Contains(loc, "belongs+to+bob") {
		t.Errorf("a change on a read-only device: %q", loc)
	}
	// The own device: no note.
	e.f.readOnly = ""
	if body := e.req("GET", "/devices", nil, nil).Body.String(); strings.Contains(body, "Read only.") || strings.Contains(body, `class="readonly"`) {
		t.Error("a read-only note on the own device")
	}
}
