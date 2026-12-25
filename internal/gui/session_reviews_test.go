package gui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// madeReview makes a token in the GUI (add a device) and returns the path of its review, which shows the join text.
func madeReview(t *testing.T, e *env) string {
	t.Helper()
	e.f.session = true
	loc := e.req("POST", "/add-device", url.Values{}, nil).Header().Get("Location")
	if w := e.req("POST", loc, url.Values{"action": {"apply"}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("apply: %d", w.Code)
	}
	if b := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(b, "MGJ1:TESTJOINTEXT") {
		t.Fatalf("no join text in the result:\n%s", b)
	}
	return loc
}

// reviewGone reports whether the review at loc no longer gives its secret (the page and the join file).
func reviewGone(e *env, loc string) bool {
	return !strings.Contains(e.req("GET", loc, nil, nil).Body.String(), "MGJ1:TESTJOINTEXT") &&
		e.req("GET", loc+"/join", nil, nil).Code == http.StatusNotFound
}

// TestLogoutDropsReviews (S-536): "Log out" deletes the reviews of the session: the join text of a token is not
// available after the logout, also not with the link of the review.
func TestLogoutDropsReviews(t *testing.T) {
	e := newEnv(t)
	e.login()
	loc := madeReview(t, e)
	if w := e.req("POST", "/logout", url.Values{}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("logout: %d", w.Code)
	}
	e.f.session = true // a new session (for example of the CLI) does not give the old reviews back
	if !reviewGone(e, loc) {
		t.Error("the review of the session gives its join text after the logout")
	}
}

// TestUserSwitchDropsReviews (S-536): a login of another user deletes the reviews of the session before it; a new
// login of the same user (an expired session) keeps them.
func TestUserSwitchDropsReviews(t *testing.T) {
	e := newEnv(t)
	e.login()
	loc := madeReview(t, e)
	e.req("GET", "/account", nil, nil) // the last identity: alice
	if w := e.req("POST", "/login", url.Values{"password": {"pw"}, "code": {"123456"}}, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("login: %d", w.Code)
	}
	if reviewGone(e, loc) {
		t.Fatal("a new login of the same user deleted the review")
	}
	e.f.user = "bob"
	if w := e.req("POST", "/login", url.Values{"user": {"bob"}, "password": {"pw2"}, "code": {"654321"}},
		nil); w.Code != http.StatusSeeOther {
		t.Fatalf("login of bob: %d", w.Code)
	}
	if !reviewGone(e, loc) {
		t.Error("the review of alice gives its join text to bob")
	}
}
