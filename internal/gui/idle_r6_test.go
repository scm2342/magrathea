package gui

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// newCountingEnv is newEnv with a backend that counts the calls of the server nodes.
func newCountingEnv(t *testing.T) (*env, *counting) {
	e := &env{t: t, now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	e.f = &fake{now: func() time.Time { return e.now }, risk: apiv1.RiskClass_RISK_CLASS_LOW}
	c := &counting{Backend: e.f}
	s, err := New(c, Options{Now: func() time.Time { return e.now }})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		t.Cleanup(func() { l.Close() })
	}
	e.s, e.h = s, s.Handler()
	u, _ := url.Parse(s.URL())
	e.host = u.Host
	return e, c
}

var (
	refreshAttr = regexp.MustCompile(`data-refresh="(\d+)"`)
	idleAttr    = regexp.MustCompile(`data-idle-refresh="(\d+)"`)
)

// Plan 67 R6 (the web GUI): an idle page (no use for a minute) makes at most 2 calls of the server nodes in a
// minute. gui.js updates an idle page after data-idle-refresh seconds (and a hidden page not at all); this test
// counts the calls of one update of each page with updates.
func TestIdlePageServerCalls(t *testing.T) {
	e, c := newCountingEnv(t)
	e.login()
	e.f.session = true
	pages := []string{"/device", "/dashboard", "/devices", "/users", "/groups", "/certificates", "/audit", "/dns",
		"/routes", "/exits", "/kubernetes", "/services", "/profiles", "/settings", "/topology", "/monitor?live=on"}
	for _, p := range pages {
		b := e.req("GET", p, nil, nil).Body.String()
		m := refreshAttr.FindStringSubmatch(b)
		if m == nil {
			t.Errorf("%s: no updates", p)
			continue
		}
		im := idleAttr.FindStringSubmatch(b)
		if im == nil {
			t.Errorf("%s: no data-idle-refresh", p)
			continue
		}
		idle, _ := strconv.Atoi(im[1])
		time.Sleep(20 * time.Millisecond) // the identity of This device in the background (whoWait)
		c.n.Store(0)
		e.req("GET", p, nil, map[string]string{"X-Magrathea-Part": "main"})
		time.Sleep(20 * time.Millisecond)
		n := c.n.Load()
		t.Logf("%s: %d calls of the server nodes in an update, active %ss, idle %ds", p, n, m[1], idle)
		if n*60 > int64(2*idle) {
			t.Errorf("%s: %d calls each %d s when idle: more than 2 in a minute", p, n, idle)
		}
	}
}

// Plan 67 B7 (question 586): a page without the lists gets its badge from the count call of the server nodes, not
// from the lists of all devices and proposals.
func TestBadgeFromCount(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.waiting = &admin.Waiting{Devices: 7, Proposals: 3}
	b := e.req("GET", "/topology", nil, nil).Body.String()
	if !strings.Contains(b, "7 waiting devices") || !strings.Contains(b, "3 proposals wait for you") {
		t.Errorf("the badge does not come from the count call:\n%s", b)
	}
}
