package mobile

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/credential"
)

// joinedCore is a core that joined the network of a test server node, with the credentials of the owner alice; it
// returns the password and the recovery codes.
func joinedCore(t *testing.T) (*Core, string, []string) {
	t.Helper()
	joinText := startNode(t)
	c := NewCore(t.TempDir(), newFakePlatform(t))
	peek, err := c.Peek(joinText)
	if err != nil {
		t.Fatal(err)
	}
	var info joinInfo
	if err := json.Unmarshal([]byte(peek), &info); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if _, err = c.Join(joinText, "phone", info.Fingerprint); err == nil {
			break
		}
		if !strings.Contains(err.Error(), "(no report)") || time.Now().After(deadline) {
			t.Fatalf("join: %v", err)
		}
	}
	tj, err := c.NewTOTP()
	if err != nil {
		t.Fatal(err)
	}
	var acct totpAccount
	if err := json.Unmarshal([]byte(tj), &acct); err != nil {
		t.Fatal(err)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(acct.Secret)
	if err != nil {
		t.Fatal(err)
	}
	const password = "a long password of alice"
	cj, err := c.SetCredentials("setup", password, credential.TOTPCode(seed, credential.TOTPStep(time.Now())))
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	if err := json.Unmarshal([]byte(cj), &codes); err != nil || len(codes) < 3 {
		t.Fatalf("recovery codes %s: %v", cj, err)
	}
	return c, password, codes
}

// guiListener records the events of the web GUI.
type guiListener struct {
	mu       sync.Mutex
	stopping int
	saved    []string // name: the first bytes
}

func (l *guiListener) Stopping() { l.mu.Lock(); l.stopping++; l.mu.Unlock() }
func (l *guiListener) Save(name, _ string, data []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.saved = append(l.saved, name+": "+string(data[:min(5, len(data))]))
}

func (l *guiListener) stops() int { l.mu.Lock(); defer l.mu.Unlock(); return l.stopping }

// webView is a browser of the link: the secret into the cookie, then the pages with the cookie.
type webView struct {
	t      *testing.T
	origin string // http://127.0.0.1:<port>
	base   string // /s/<base>/
	h      *http.Client
}

func openLink(t *testing.T, link string) *webView {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil || u.Hostname() != "127.0.0.1" || !strings.HasPrefix(u.Path, "/s/") || u.Fragment == "" {
		t.Fatalf("the link %q: %v", link, err)
	}
	jar, _ := cookiejar.New(nil)
	v := &webView{t: t, origin: "http://" + u.Host, base: u.Path,
		h: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if code, _, _ := v.do("POST", "auth", url.Values{"secret": {u.Fragment}}); code != http.StatusNoContent {
		t.Fatalf("auth: %d", code)
	}
	return v
}

// do sends a request below the base (path without the base); it returns the status, the Location and the body.
func (v *webView) do(method, path string, form url.Values) (int, string, string) {
	v.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, _ := http.NewRequest(method, v.origin+v.base+path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.Header.Set("Origin", v.origin)
	resp, err := v.h.Do(r)
	if err != nil {
		v.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimPrefix(resp.Header.Get("Location"), v.base), string(b)
}

// raw is a request of another app (A7c): any path, the correct Host and Origin, no cookie.
func raw(t *testing.T, v *webView, method, path string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest(method, v.origin+path, strings.NewReader(""))
	r.Header.Set("Origin", v.origin)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %s", what)
		}
	}
}

// TestWebGUI (plan 46 §5.1): the web GUI of the app: the link, the attacker A7c, the session with the native tabs,
// a download through Save, the stop at a second open, at CloseWebGUI, after a theft and at the logout.
func TestWebGUI(t *testing.T) {
	c, password, codes := joinedCore(t)
	l1 := &guiListener{}
	link, err := c.OpenWebGUI(l1)
	if err != nil {
		t.Fatal(err)
	}
	v := openLink(t, link)
	if code, loc, _ := v.do("GET", "start", nil); code != http.StatusSeeOther || loc != "login" {
		t.Fatalf("the start without a session: %d %q", code, loc)
	}
	// A7c: without the base HTTP 404 without text; with the base and without the cookie HTTP 403.
	if code, body := raw(t, v, "GET", "/"); code != http.StatusNotFound || body != "" {
		t.Errorf("outside the base: %d %q", code, body)
	}
	if code, _ := raw(t, v, "POST", v.base+"login"); code != http.StatusForbidden {
		t.Errorf("the base without the cookie: %d", code)
	}
	// The login in the web GUI writes the session file: the native tabs see it.
	if code, loc, _ := v.do("POST", "login", url.Values{"password": {password}, "recovery": {"1"}, "code": {codes[1]},
		"next": {"/start"}}); code != http.StatusSeeOther || strings.Contains(loc, "error") {
		t.Fatalf("the login: %d %q", code, loc)
	}
	if who, err := c.WhoAmI(); err != nil || !strings.Contains(who, `"session":`) {
		t.Fatalf("the native WhoAmI after the login in the web GUI: %s %v", who, err)
	}
	if code, loc, _ := v.do("GET", "start", nil); loc != "dashboard" {
		t.Fatalf("the start with a session: %d %q", code, loc)
	}
	if code, _, body := v.do("GET", "devices", nil); code != http.StatusOK || !strings.Contains(body, "phone") ||
		strings.Contains(body, "This device") {
		t.Fatalf("the devices: %d", code)
	}
	if code, _, _ := v.do("GET", "device", nil); code != http.StatusNotFound {
		t.Errorf("This device: %d", code)
	}
	// A download: the join file of "Add a device" goes to Save, not to the WebView.
	code, review, _ := v.do("POST", "add-device", url.Values{})
	if code != http.StatusSeeOther || !strings.HasPrefix(review, "review/") {
		t.Fatalf("add device: %d %q", code, review)
	}
	if code, loc, _ := v.do("POST", review, url.Values{"action": {"apply"}}); code != http.StatusSeeOther ||
		strings.Contains(loc, "error") {
		t.Fatalf("apply: %d %q", code, loc)
	}
	if code, loc, _ := v.do("GET", review+"/join", nil); code != http.StatusSeeOther || !strings.Contains(loc, "notice=Choose") {
		t.Fatalf("the join file: %d %q", code, loc)
	}
	if len(l1.saved) != 1 || !strings.Contains(l1.saved[0], ".mgjoin: MGJ1:") {
		t.Fatalf("Save: %v", l1.saved)
	}
	// A new link for a new WebView; a second open stops the first GUI.
	if _, err := c.WebGUILink(); err != nil {
		t.Fatal(err)
	}
	l2 := &guiListener{}
	link2, err := c.OpenWebGUI(l2)
	if err != nil {
		t.Fatal(err)
	}
	if l1.stops() != 1 {
		t.Errorf("the first GUI: %d Stopping", l1.stops())
	}
	// A second use of the secret: the theft stop.
	v2 := openLink(t, link2)
	u, _ := url.Parse(link2)
	if code, _, _ := v2.do("POST", "auth", url.Values{"secret": {u.Fragment}}); code != http.StatusForbidden {
		t.Errorf("the second use of the secret: %d", code)
	}
	waitFor(t, "Stopping after the theft", func() bool { return l2.stops() == 1 })
	if _, err := c.WebGUILink(); err == nil {
		t.Error("a link of a stopped GUI")
	}
	// CloseWebGUI, and the logout stops the GUI.
	l3 := &guiListener{}
	if _, err := c.OpenWebGUI(l3); err != nil {
		t.Fatal(err)
	}
	c.CloseWebGUI()
	if l3.stops() != 1 {
		t.Errorf("CloseWebGUI: %d Stopping", l3.stops())
	}
	l4 := &guiListener{}
	if _, err := c.OpenWebGUI(l4); err != nil {
		t.Fatal(err)
	}
	if err := c.Logout(); err != nil {
		t.Fatal(err)
	}
	if l4.stops() != 1 {
		t.Errorf("the logout: %d Stopping", l4.stops())
	}
}

// TestWebGUISession (plan 46 §3.6): a native login applies in the running web GUI.
func TestWebGUISession(t *testing.T) {
	c, password, codes := joinedCore(t)
	l := &guiListener{}
	link, err := c.OpenWebGUI(l)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWebGUI()
	v := openLink(t, link)
	if _, loc, _ := v.do("GET", "start", nil); loc != "login" {
		t.Fatalf("before the login: %q", loc)
	}
	time.Sleep(20 * time.Millisecond) // another modification time of the session file
	if err := c.Login(password, "", codes[2]); err != nil {
		t.Fatal(err)
	}
	if _, loc, _ := v.do("GET", "start", nil); loc != "dashboard" {
		t.Fatalf("after the native login: %q", loc)
	}
}

// TestCoreDevice (plan 46 §3.3): the device of the web GUI reads the status and the debug mode; the functions of
// "This device" answer the error of the app.
func TestCoreDevice(t *testing.T) {
	c, _, _ := joinedCore(t)
	d := coreDevice{c}
	ctx := context.Background()
	if st, err := d.Status(ctx); err != nil || st.GetDeviceName() != "phone" {
		t.Errorf("Status: %v %v", st, err)
	}
	if _, err := d.Debug(ctx); err != nil {
		t.Errorf("Debug: %v", err)
	}
	if _, err := d.SetExit(ctx, "off"); err == nil || !strings.Contains(err.Error(), "in the app") {
		t.Errorf("SetExit: %v", err)
	}
	if err := d.SetConnected(ctx, false); err == nil || !strings.Contains(err.Error(), "in the app") {
		t.Errorf("SetConnected: %v", err)
	}
}

// TestCloseWebGUIOf (S-128, SR-2026-12-04b): the late close of an old screen (its link) does not stop the GUI of a
// new screen.
func TestCloseWebGUIOf(t *testing.T) {
	c, _, _ := joinedCore(t)
	old, err := c.OpenWebGUI(&guiListener{})
	if err != nil {
		t.Fatal(err)
	}
	l := &guiListener{}
	if _, err := c.OpenWebGUI(l); err != nil {
		t.Fatal(err)
	}
	c.CloseWebGUIOf(old)
	if _, err := c.WebGUILink(); err != nil || l.stops() != 0 {
		t.Fatalf("the close of the old screen stopped the new GUI: %v, %d", err, l.stops())
	}
	link, _ := c.WebGUILink()
	c.CloseWebGUIOf(link)
	if l.stops() != 1 {
		t.Errorf("the close of the own link: %d Stopping", l.stops())
	}
}
