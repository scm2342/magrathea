package gui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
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
