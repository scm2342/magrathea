package gui

import (
	"net/url"
	"strings"
	"testing"
)

// The tests of the GUI review of release 0.54 (groups E and G): the texts of the pages.

// TestCredentialsTexts (R1 M5, M8, L5, L6): the error of a short password has no package prefix; the result names
// what changed; a user with a session gets no "Log in" link; the page Account links to Credentials once; the login
// form has the login of the user as the value, not "(empty: alice)".
func TestCredentialsTexts(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.noCredentials = true
	loc := e.req("POST", "/credentials/start", url.Values{"password": {"short"}, "password2": {"short"}}, nil).Header().Get("Location")
	if q, _ := url.Parse(loc); strings.Contains(q.Query().Get("error"), "credential:") ||
		!strings.Contains(q.Query().Get("error"), "The password needs at least") {
		t.Errorf("the error of a short password: %s", loc)
	}
	e.f.noCredentials, e.f.session = false, true
	b := e.req("POST", "/credentials/recovery", url.Values{}, nil).Body.String()
	if !strings.Contains(b, "New recovery codes are set: the old ones do not work any more.") ||
		strings.Contains(b, "The credentials are set.") || strings.Contains(b, `href="/login?next=/device"`) {
		t.Errorf("the result of new recovery codes:\n%s", b)
	}
	b = e.req("POST", "/credentials/password", url.Values{"password": {"a long password 1"}, "password2": {"a long password 1"}}, nil).Body.String()
	if !strings.Contains(b, "The password is changed.") {
		t.Error("the result of a new password")
	}
	if b := e.req("GET", "/account", nil, nil).Body.String(); strings.Count(b, `href="/credentials"`) != 1 {
		t.Errorf("the account page links to Credentials %d times", strings.Count(b, `href="/credentials"`))
	}
	b = e.req("GET", "/login", nil, nil).Body.String()
	if strings.Contains(b, "(empty: ") || !strings.Contains(b, `name="user" value="alice"`) {
		t.Error("the user field of the login")
	}
}
