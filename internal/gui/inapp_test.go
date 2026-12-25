package gui

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// inApp is the mode of the Android app (plan 46 §3.2).
func inApp(o *Options) { o.InApp, o.Host = true, "127.0.0.1" }

// TestInAppRoutes (plan 46 §5.1): the mode of the app removes the routes of "This device", the passkeys, the OIDC
// login, the page "Desktop" and the onboarding (HTTP 404); outside the base the 404 has no text.
func TestInAppRoutes(t *testing.T) {
	e := newEnvWith(t, inApp)
	e.login()
	e.f.session = true
	for _, c := range []struct{ method, path string }{
		{"GET", "/device"}, {"POST", "/exit"}, {"POST", "/device/tunnel"}, {"POST", "/device/connection"},
		{"POST", "/device/forget"}, {"GET", "/device/forget"}, {"GET", "/device/add"}, {"POST", "/devices/left"}, {"POST", "/device/debug"},
		{"POST", "/webauthn/begin"}, {"POST", "/webauthn/finish"}, {"GET", "/login/oidc"}, {"GET", "/desktop"},
		{"POST", "/desktop"}, {"GET", "/join"},
	} {
		if w := e.req(c.method, c.path, url.Values{}, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d", c.method, c.path, w.Code)
		}
	}
	e.raw = true
	for _, p := range []string{"/oidc/callback?state=x&code=y", "/other"} {
		if w := e.req("GET", p, nil, nil); w.Code != http.StatusNotFound || w.Body.Len() != 0 {
			t.Errorf("%s: %d %q", p, w.Code, w.Body.String())
		}
	}
	e.raw = false
	b := e.req("GET", "/dashboard", nil, nil).Body.String()
	if strings.Contains(b, "This device") || !strings.Contains(b, "Devices") {
		t.Errorf("the navigation: %s", b)
	}
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp"}}
	e.f.session = false
	if b := e.req("GET", "/login", nil, nil).Body.String(); strings.Contains(b, "data-passkey") ||
		strings.Contains(b, "/login/oidc") || !strings.Contains(b, `name="password"`) {
		t.Errorf("the login page: %s", b)
	}
	e.f.session = true
	if b := e.req("GET", "/account", nil, nil).Body.String(); strings.Contains(b, "data-passkey") ||
		strings.Contains(b, "/login/oidc") {
		t.Errorf("the account page: %s", b)
	}
}

// TestInAppStart (plan 46 §3.2): the start page is the dashboard (a read role), else "Account", else the login.
func TestInAppStart(t *testing.T) {
	e := newEnvWith(t, inApp)
	e.login()
	for _, c := range []struct {
		session bool
		roles   []string
		want    string
	}{{true, nil, "/dashboard"}, {true, []string{"debugger"}, "/account"}, {false, nil, "/login"}} {
		e.f.session, e.f.roles = c.session, c.roles
		if loc := e.req("GET", "/start", nil, nil).Header().Get("Location"); loc != c.want {
			t.Errorf("%v %v: %q", c.session, c.roles, loc)
		}
	}
}

// TestInAppHost (plan 46 §4.3): with Host 127.0.0.1, Listen binds only 127.0.0.1, the link has 127.0.0.1, and the
// Host localhost:<port> gets HTTP 421.
func TestInAppHost(t *testing.T) {
	s, err := New(&fake{now: time.Now}, Options{InApp: true, Host: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		defer l.Close()
	}
	if len(ls) != 1 || !ls[0].Addr().(*net.TCPAddr).IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("listeners: %v", ls)
	}
	u, _ := url.Parse(s.URL())
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || !strings.HasPrefix(u.Path, "/s/") {
		t.Fatalf("the link: %s", s.URL())
	}
	r, _ := http.NewRequest("GET", u.Path, nil)
	r.Host = "localhost:" + u.Port()
	w := &recorder{h: http.Header{}}
	s.Handler().ServeHTTP(w, r)
	if w.code != http.StatusMisdirectedRequest {
		t.Errorf("Host localhost: %d", w.code)
	}
}

// recorder is a minimal http.ResponseWriter.
type recorder struct {
	h    http.Header
	code int
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(c int)           { r.code = c }

// TestSave (plan 46 §3.7): with Save, a download gives its bytes to Save and goes back to its page with the notice.
func TestSave(t *testing.T) {
	type saved struct {
		name, mime string
		data       []byte
	}
	var got []saved
	e := newEnvWith(t, func(o *Options) {
		inApp(o)
		o.Save = func(name, mime string, data []byte) error {
			got = append(got, saved{name, mime, data})
			return nil
		}
	})
	e.login()
	e.f.session = true
	e.f.stepUp = e.now.Add(10 * time.Minute)
	w := e.req("POST", "/advanced/backup", url.Values{}, nil)
	if len(got) != 1 || !strings.HasPrefix(got[0].name, "magrathea-backup-") ||
		!strings.HasPrefix(string(got[0].data), "age-encryption.org") || w.Code != http.StatusSeeOther ||
		!strings.Contains(w.Header().Get("Location"), "/advanced?notice=Choose") {
		t.Fatalf("backup: %d %v %v", w.Code, w.Header(), got)
	}
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp"}}
	if w := e.req("POST", "/advanced/idps/idp_1/descriptor", url.Values{}, nil); len(got) != 2 ||
		got[1].name != "magrathea-oidc.mgjoin" || string(got[1].data) != "MGJ1:corp\n" || w.Code != http.StatusSeeOther {
		t.Fatalf("descriptor: %d %v", w.Code, got)
	}
	loc := e.req("POST", "/add-device", url.Values{}, nil).Header().Get("Location")
	e.req("POST", loc, url.Values{"action": {"apply"}}, nil)
	if w := e.req("GET", loc+"/join", nil, nil); len(got) != 3 || !strings.HasSuffix(got[2].name, ".mgjoin") ||
		!strings.HasPrefix(string(got[2].data), "MGJ1:") || !strings.HasPrefix(w.Header().Get("Location"), loc+"?notice=") {
		t.Fatalf("join file: %d %v %v", w.Code, w.Header(), got)
	}
}

// TestStopping (plan 46 §3.5): Stopping is called once, while the listener still accepts, for the end of the
// context, the idle stop and the theft stop (F41).
func TestStopping(t *testing.T) {
	for _, how := range []string{"context", "idle", "theft"} {
		t.Run(how, func(t *testing.T) {
			var mu sync.Mutex
			calls, open := 0, false
			var addr string
			o := Options{InApp: true, Host: "127.0.0.1", Stopping: func() {
				mu.Lock()
				defer mu.Unlock()
				calls++
				if c, err := net.Dial("tcp", addr); err == nil {
					open = true
					c.Close()
				}
			}}
			if how == "idle" {
				o.IdleStop = 50 * time.Millisecond
			}
			s, err := New(&fake{now: time.Now}, o)
			if err != nil {
				t.Fatal(err)
			}
			ls, err := s.Listen()
			if err != nil {
				t.Fatal(err)
			}
			addr = ls[0].Addr().String()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx, ls) }()
			switch how {
			case "context":
				cancel()
			case "theft":
				u, _ := url.Parse(s.URL())
				post := func() {
					r, _ := http.NewRequest("POST", "http://"+addr+u.Path+"auth",
						strings.NewReader(url.Values{"secret": {u.Fragment}}.Encode()))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					r.Header.Set("Origin", "http://"+addr)
					if resp, err := http.DefaultClient.Do(r); err == nil {
						resp.Body.Close()
					}
				}
				post()
				post() // the second use: the theft stop
			}
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the GUI did not stop")
			}
			mu.Lock()
			defer mu.Unlock()
			if calls != 1 || !open {
				t.Errorf("Stopping: %d calls, listener open %v", calls, open)
			}
		})
	}
}

// TestInAppPasskeyReview (plan 46 §3.2): in the app, a change that needs a passkey shows the note and no button for
// the approval.
func TestInAppPasskeyReview(t *testing.T) {
	e := newEnvWith(t, inApp)
	e.login()
	e.f.session, e.f.stepUpPolicy = true, "webauthn"
	e.f.risk = apiv1.RiskClass_RISK_CLASS_CRITICAL
	loc := e.req("POST", "/devices/dev_laptop/revoke", url.Values{}, nil).Header().Get("Location")
	b := e.req("GET", loc, nil, nil).Body.String()
	if !strings.Contains(b, "This change needs a passkey: approve it in the web GUI on a computer.") ||
		strings.Contains(b, "data-passkey") || strings.Contains(b, `value="apply"`) {
		t.Fatalf("the review: %s", b)
	}
}

// TestInAppNoSign (S-120, SR-2026-12-04b): in the mode of the app the answers to another app (a wrong Host, a wrong
// Origin) have no text: a scan of the ports does not find Magrathea (plan 46 §3.2).
func TestInAppNoSign(t *testing.T) {
	e := newEnvWith(t, inApp)
	e.login()
	r := httptest.NewRequest("GET", e.s.prefix+"dashboard", nil)
	r.Host = "evil.example:80"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != http.StatusMisdirectedRequest || w.Body.Len() != 0 {
		t.Errorf("a wrong Host: %d %q", w.Code, w.Body.String())
	}
	if w := e.req("POST", "/documents", url.Values{}, map[string]string{"Origin": "http://evil.example"}); w.Code != http.StatusForbidden ||
		w.Body.Len() != 0 {
		t.Errorf("a wrong Origin: %d %q", w.Code, w.Body.String())
	}
}
