package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestFailuresAreErrors (the gallery review, finding 1): a refused form ("…; nothing changed.") and an error of the
// node go to the page as an error (red, role alert), not as a notice (green); the command of the offline root is a
// warning with the command apart (finding 13).
func TestFailuresAreErrors(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	w := e.req("POST", "/dns", url.Values{"name": {""}, "type": {"A"}, "value": {""}}, nil)
	loc := w.Header().Get("Location")
	u, _ := url.Parse(loc)
	if u.Query().Get("notice") != "" || !strings.Contains(u.Query().Get("error"), "nothing changed") {
		t.Fatalf("a refused form: %s", loc)
	}
	b := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(b, `<p class="error" role="alert">A record needs`) || strings.Contains(b, `class="notice"`) {
		t.Fatalf("the error on the page: %s", b)
	}
	e.f.offlineRoot = true
	loc = e.req("POST", "/advanced/nodes/nod_n2/promote", url.Values{}, nil).Header().Get("Location")
	u, _ = url.Parse(loc)
	if u.Query().Get("notice") != "" || !strings.Contains(u.Query().Get("cmd"), "-root-key") {
		t.Fatalf("the offline root: %s", loc)
	}
	b = e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(b, `<p class="warn" role="status">This network has an offline root`) ||
		!strings.Contains(b, `<pre class="cmd">magrathea admin node promote`) {
		t.Fatalf("the command on the page: %s", b)
	}
}
