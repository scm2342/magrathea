package gui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/errtext"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/localcred"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/topology"
)

// pageSet has one template for each page: the layout with the "main" of the page.
type pageSet struct{ t map[string]*template.Template }

var funcs = template.FuncMap{
	"join":        strings.Join,
	"lower":       strings.ToLower,
	"ms":          func(v int64) string { return admin.DurationInput(time.Duration(v) * time.Millisecond) }, // a field
	"dur":         durText,                                                                                  // a text
	"pathText":    admin.PathText,                                                                           // plan 34
	"int":         func(v uint32) int { return int(v) },
	"time":        localTime,
	"stateClass":  stateClass,
	"accessClass": accessClass,        // the gallery review M1
	"peersText":   peersText,          // the gallery review M6
	"stateNotice": labels.StateNotice, // plan 67 B11
	// The new tunnels of this device (plan 65 step a): the newest 20, the texts of status -peers.
	"connects": func(cs []*localv1.LocalConnect) []*localv1.LocalConnect { return cs[:min(len(cs), 20)] },
	"connectTime": func(c *localv1.LocalConnect) string {
		return time.UnixMilli(c.GetTimeMs()).Local().Format(time.TimeOnly)
	},
	"connectPeer":     devclient.ConnectPeer,
	"connectPath":     devclient.ConnectPath,
	"connectNotes":    devclient.ConnectNotes,
	"connectDuration": devclient.ConnectDuration,
	// stateWord and stateRest split a state cell: the badge is the word before the first comma (finding 5).
	"stateWord": func(s string) string { w, _, _ := strings.Cut(s, ","); return w },
	"stateRest": func(s string) string { _, r, _ := strings.Cut(s, ","); return strings.TrimSpace(r) },
	"breakable": breakable, // GUI review 0.54 (R2 B1)
	// at is the element i of a list, or "" (the column of a cell).
	"at": func(l []string, i int) string {
		if i < len(l) {
			return l[i]
		}
		return ""
	},
	"plural": func(n int, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	},
}

// stateClass is the class of the badge of a state (the first word of the text): the word stays, the color helps.
// accessClass is the style of the state of the network access of this device (the gallery review M1): the ended
// network access is an error, not a warning.
func accessClass(state string) string {
	switch state {
	case devclient.AccessEnded:
		return "error"
	case devclient.AccessWarning:
		return "warn"
	}
	return "info"
}

func stateClass(state string) string {
	word, _, _ := strings.Cut(strings.TrimSpace(state), ",")
	word, _, _ = strings.Cut(word, " ")
	switch word {
	case "active", "enabled", "online", "running", "on":
		return "b-ok"
	case "pending", "quarantined", "suspended", "holding", "halted", "restricted":
		return "b-warn"
	case "revoked", "expired", "offline", "failed":
		return "b-err"
	}
	return "b-dim"
}

// parsePages parses the pages; {{base}} is the path of the pages without the last slash (F40); {{instance}} is the key
// of this start of the server (S-110); {{stopHint}} is the next step after a stop of the GUI (GUI-10).
// rulesTest: this binary can test identity rules (Options.RulesTest).
func parsePages(base, instance, stopHint string, inApp, rulesTest bool) (*pageSet, error) {
	fm := template.FuncMap{"base": func() string { return strings.TrimSuffix(base, "/") },
		"instance":     func() string { return instance },
		"stopHint":     func() string { return stopHint },
		"inapp":        func() bool { return inApp }, // plan 46: no passkeys and no OIDC login in the app
		"rulesTest":    func() bool { return rulesTest },
		"maxLiveHosts": func() int { return topology.MaxLiveHosts },
		"modes":        func() []string { return []string{"off", "optional", "default-on", "required"} },
		"kills":        func() []string { return []string{"default", "on", "off"} },
		"approvals":    func() []string { return []string{"auto", "auto-restricted", "holding", "approval"} },
		"roles":        func() []string { return userRoles },
		"idpLimits":    func() []admin.IdpSettingField { return admin.IdpSettingFields }, // plan 55 §6
		"idpText":      admin.IdpText,
		"rules":        func() []string { return []string{"simple", "advanced", "locked"} },
		"managements":  func() []string { return []string{"manual", "automatic"} },
		"methods":      func() []string { return []string{"password", "totp", "recovery", "webauthn"} },
		"stepups":      func() []string { return []string{"any", "webauthn", "webauthn-high"} },
		"debugScopes":  func() []string { return debugScopes },
		"scopeWords":   consent.ScopeWords} // S-467: the data of each scope in the question of the session
	for k, v := range funcs {
		fm[k] = v
	}
	fm["settingChoices"] = settingChoices
	ps := &pageSet{t: map[string]*template.Template{}}
	names, err := fs.Glob(files, "templates/page_*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		name := strings.TrimSuffix(strings.TrimPrefix(n, "templates/page_"), ".html")
		t, err := template.New("layout.html").Funcs(fm).ParseFS(files, "templates/layout.html", "templates/parts.html", n)
		if err != nil {
			return nil, err
		}
		ps.t[name] = t
	}
	return ps, nil
}

// render writes the page. With the header X-Magrathea-Part, only the main part (the updates of gui.js).
func (ps *pageSet) render(w http.ResponseWriter, name string, d *pageData) {
	ps.renderStatus(w, nil, name, d, http.StatusOK)
}

func (ps *pageSet) renderStatus(w http.ResponseWriter, r *http.Request, name string, d *pageData, status int) {
	t := ps.t[name]
	if t == nil {
		http.Error(w, "magrathea gui: no page "+name, http.StatusInternalServerError)
		return
	}
	root := "layout.html"
	if r != nil {
		switch r.Header.Get("X-Magrathea-Part") {
		case "main": // an update: the header and the main part (GUI-13)
			root = "update"
		case "panel": // the actions of one row of a list (plan 67 B5)
			if t.Lookup("panel") != nil {
				root = "panel"
			}
		}
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, root, d); err != nil {
		http.Error(w, "magrathea gui: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if root != "layout.html" && status == http.StatusOK {
		// An update of gui.js (plan 67 B5): the same part as before is not sent again, and the page does not change.
		sum := sha256.Sum256(buf.Bytes())
		tag := `"` + hex.EncodeToString(sum[:16]) + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// pageData is the data of each page: the header and the data of the page.
type pageData struct {
	Title    string
	Tab      string
	Tabs     []tabLink
	Who      *apiv1.WhoAmIResponse
	LoggedIn bool
	Session  string     // the end of the session, for the header
	StepUp   string     // the end of the step-up, or "no step-up"
	Badge    string     // pending devices, proposals that wait for this user
	Nav      []navGroup // the left navigation: the tabs in groups (design option B)
	Notice   string
	Info     string // a neutral notice: nothing changed, and that is no error (a cancelled review, GUI-19)
	Error    string
	Warn     string // a warning after a redirect: the change needs a step outside the GUI
	Managed  string // the object types of the page are managed by a file (plan 43 §9)
	Cmd      string // the command of Warn, shown apart (a copy and no line break inside an option)
	Peers    int    // after a login: the own WireGuard peers that end with the network access (a link to WireGuard)
	Refresh  int    // gui.js updates the main part after this number of seconds (0: no updates; plan 67 B5)
	Page     any
}

type tabLink struct {
	Name, Path string
	Group      string // the group of the navigation
	Active     bool
}

// navGroup is a group of the navigation with its tabs; a group without tabs is not shown.
type navGroup struct {
	Name string
	Tabs []tabLink
}

// navGroups are the groups of the navigation, in their order.
var navGroups = []string{"My device", "Network", "People", "Security", "Advanced"}

// group puts the tabs into the groups of the navigation, in the order of navGroups and of the tabs.
func group(tabs []tabLink) []navGroup {
	var out []navGroup
	for _, g := range navGroups {
		ng := navGroup{Name: g}
		for _, t := range tabs {
			if t.Group == g {
				ng.Tabs = append(ng.Tabs, t)
			}
		}
		if len(ng.Tabs) > 0 {
			out = append(out, ng)
		}
	}
	return out
}

// readRoles are the roles that can read the network (the server checks the same list).
var readRoles = labels.ReadRoles

func canRead(roles []string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(readRoles, r) })
}

// routes are the pages behind the cookie.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	// S-113: the check of an open page (gui.js): the answer has the key of this start (withCookie), no body.
	mux.HandleFunc("GET /alive", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if s.o.Onboard != nil { // plan 40 step e: only the guided onboarding
		s.joinRoutes(mux)
		return mux
	}
	mux.HandleFunc("GET /{$}", s.startPage)
	mux.HandleFunc("GET /start", s.startPage) // after the start of gui.js: a URL other than the start page
	mux.HandleFunc("GET /dashboard", s.dashboardPage)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginPost)
	if !s.o.InApp { // plan 46 §3.2: "This device" is in the native tabs of the app
		mux.HandleFunc("GET /device", s.devicePage)
		mux.HandleFunc("POST /exit", s.exitPost)
		mux.HandleFunc("POST /device/tunnel", s.tunnelPost)                                 // release 0.28 (plan 36)
		mux.HandleFunc("POST /device/connection", s.connectionPost)                         // release 0.33 (ADR-0066)
		mux.HandleFunc("POST /device/forget", s.forgetPost)                                 // release 0.33 (plan 41 §2.2)
		mux.HandleFunc("GET /device/forget", func(w http.ResponseWriter, r *http.Request) { // the tray: the card, open
			http.Redirect(w, r, "/device?forget=ask#h-forget", http.StatusSeeOther)
		})
		mux.HandleFunc("GET /device/add", func(w http.ResponseWriter, r *http.Request) { // the tray: "Add a device" (TRAY-11)
			http.Redirect(w, r, "/device#h-add", http.StatusSeeOther)
		})
		mux.HandleFunc("POST /devices/left", s.deviceLeft) // release 0.33 (plan 41 §2.2, P-12)
	}
	mux.HandleFunc("POST /add-device", s.addDevicePost)
	mux.HandleFunc("GET /review/{id}", s.reviewPage)
	mux.HandleFunc("POST /review/{id}", s.reviewPost)
	mux.HandleFunc("GET /review/{id}/join", s.joinFile)
	mux.HandleFunc("GET /review/{id}/file/{name}", s.resultFileDownload)
	s.adminRoutes(mux)
	s.debugRoutes(mux)
	s.reportsRoutes(mux)
	s.monitorRoutes(mux) // plan 55 §6
	s.topologyRoutes(mux)
	s.idleRoutes(mux)      // release 0.28 (plan 35)
	s.documentRoutes(mux)  // release 0.35 (plan 47)
	s.wireguardRoutes(mux) // release 0.50 (plan 58)
	if !s.o.InApp {
		s.desktopRoutes(mux) // release 0.29 (plan 37)
	}
	s.passkeyRoutes(mux)
	return mux
}

// do runs one call of the backend, with the timeout, one at a time.
func (s *Server) do(r *http.Request, f func(ctx context.Context) error) error {
	return s.doFor(r, s.o.Timeout, f)
}

// doFor is do with another timeout (a call that can wait for a node and a password dialog of polkit).
func (s *Server) doFor(r *http.Request, d time.Duration, f func(ctx context.Context) error) error {
	s.call.Lock()
	defer s.call.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), d)
	defer cancel()
	return f(ctx)
}

// local runs one call of the agent of this device. It does not wait for the calls of the server nodes: the local
// state and the local actions ("Disconnect", "Reconnect") work when no server node answers (plan 67 B3, GUI-02).
func (s *Server) local(r *http.Request, f func(ctx context.Context) error) error {
	s.localCall.Lock()
	defer s.localCall.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), s.o.Timeout)
	defer cancel()
	return f(ctx)
}

// whoWait is the longest time that a page of this device waits for the identity of a server node; then it shows the
// last identity, and the call ends in the background (plan 67 B3, the target R1 of 500 ms for the local state).
const whoWait = 300 * time.Millisecond

// whoAmI gets the identity of the user. A page of this device (fast) waits at most whoWait and then takes the last
// identity; at most one call runs in the background. stale: the identity is the last one, not a new answer.
func (s *Server) whoAmI(r *http.Request, fast bool) (who *apiv1.WhoAmIResponse, stale bool, err error) {
	if !fast {
		err = s.do(r, func(ctx context.Context) (err error) { who, err = s.b.WhoAmI(ctx); return err })
		if err == nil {
			s.keepWho(who)
		}
		return who, false, err
	}
	s.whoMu.Lock()
	if s.whoBusy {
		who = s.who
		s.whoMu.Unlock()
		return who, true, nil
	}
	s.whoBusy = true
	s.whoMu.Unlock()
	type result struct {
		who *apiv1.WhoAmIResponse
		err error
	}
	ch := make(chan result, 1)
	bg := r.WithContext(context.WithoutCancel(r.Context())) // the call ends in the background after the page
	go func() {
		var res result
		res.err = s.do(bg, func(ctx context.Context) (err error) { res.who, err = s.b.WhoAmI(ctx); return err })
		if res.err == nil {
			s.keepWho(res.who)
		}
		s.whoMu.Lock()
		s.whoBusy = false
		s.whoMu.Unlock()
		ch <- res
	}()
	select {
	case res := <-ch:
		return res.who, false, res.err
	case <-time.After(whoWait):
		s.whoMu.Lock()
		who = s.who
		s.whoMu.Unlock()
		return who, true, nil
	}
}

func (s *Server) keepWho(who *apiv1.WhoAmIResponse) {
	s.whoMu.Lock()
	s.who, s.whoAt = who, s.o.Now()
	s.whoMu.Unlock()
}

// base fills the header: the identity, the session and the tabs.
func (s *Server) base(r *http.Request, tab, title string) *pageData {
	q := r.URL.Query()
	d := &pageData{Title: title, Tab: tab, Notice: q.Get("notice"), Info: q.Get("info"), Error: q.Get("error"), Warn: q.Get("warn"),
		Cmd: q.Get("cmd")}
	if n, err := strconv.Atoi(q.Get("peers")); err == nil && n > 0 && n < 1000 {
		d.Peers = n // the gallery review M6
	}
	who, stale, err := s.whoAmI(r, tab == "device")
	if err != nil && connect.CodeOf(err) != connect.CodeUnauthenticated {
		d.Error = joinErr(d.Error, "Identity: "+errText(err))
	}
	if stale {
		d.Warn = joinErr(d.Warn, "No server node answered yet. The state of this device is current; the account "+
			"and the session are from the last answer.")
	}
	d.Who = who
	now := s.o.Now()
	if se := who.GetSession(); se != nil && time.UnixMilli(se.GetExpiresMs()).After(now) {
		d.LoggedIn = true
		d.Session = "session until " + time.UnixMilli(se.GetExpiresMs()).Local().Format("15:04")
		d.StepUp = "no step-up"
		if until := time.UnixMilli(se.GetStepUpUntilMs()); until.After(now) {
			d.StepUp = "step-up until " + until.Local().Format("15:04")
		}
	}
	d.Tabs = []tabLink{{Name: "This device", Path: "/device", Group: "My device"}}
	if s.o.InApp { // plan 46: the native tabs of the app
		d.Tabs = nil
	}
	if s.o.Desktop != nil { // release 0.29: the GUI inside the tray
		d.Tabs = append(d.Tabs, tabLink{Name: "Desktop", Path: "/desktop", Group: "My device"})
	}
	if d.LoggedIn {
		d.Tabs = append(d.Tabs, tabLink{Name: "Account", Path: "/account", Group: "My device"},
			tabLink{Name: "Documents", Path: "/documents", Group: "My device"}, // release 0.35 (plan 47)
			tabLink{Name: "WireGuard", Path: "/wireguard", Group: "My device"}, // release 0.50 (plan 58)
			tabLink{Name: "Reports", Path: "/reports", Group: "My device"})     // release 0.53 (plan 65 §7)
	}
	if d.LoggedIn && canRead(who.GetRoles()) {
		d.Tabs = append(d.Tabs, adminTabs...)
		d.Managed = s.managedNote(r, tab)
	}
	if d.LoggedIn && (canRead(who.GetRoles()) || slices.Contains(who.GetRoles(), "debugger")) {
		d.Tabs = append(d.Tabs, tabLink{Name: "Debug", Path: "/debug", Group: "Advanced"})
	}
	if d.LoggedIn && hasAny(who.GetRoles(), monitorRoles...) {
		d.Tabs = append(d.Tabs, tabLink{Name: "Monitor", Path: "/monitor", Group: "Advanced"})
	}
	if s.o.LoginOnly {
		d.Tabs = nil
	}
	for i := range d.Tabs {
		d.Tabs[i].Active = d.Tabs[i].Path == "/"+tab
	}
	d.Nav = group(d.Tabs)
	return d
}

// withBadge fills the count of the waiting work in the header (pages that do not get the lists anyway).
func (s *Server) withBadge(r *http.Request, d *pageData) {
	if d.LoggedIn && canRead(d.Who.GetRoles()) && !s.o.LoginOnly {
		var w admin.Waiting
		if s.do(r, func(ctx context.Context) error { // one count call, not the lists (plan 67 B7)
			var err error
			w, err = s.b.Waiting(ctx, d.Who.GetUserId())
			return err
		}) == nil {
			d.Badge = badgeText(w)
		}
	}
}

// startPage is the start: the dashboard for the roles that can read the network, else "This device".
func (s *Server) startPage(w http.ResponseWriter, r *http.Request) {
	path := "/device"
	if s.o.InApp { // plan 46 §3.2: the dashboard, else Account, else the login
		path = "/login"
	}
	if !s.o.LoginOnly {
		var who *apiv1.WhoAmIResponse
		_ = s.do(r, func(ctx context.Context) (err error) { who, err = s.b.WhoAmI(ctx); return err })
		se := who.GetSession()
		loggedIn := se != nil && time.UnixMilli(se.GetExpiresMs()).After(s.o.Now())
		switch {
		case loggedIn && canRead(who.GetRoles()):
			path = "/dashboard"
		case loggedIn && s.o.InApp:
			path = "/account"
		}
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// redirect goes back to a page with a notice (POST, redirect, GET).
func redirect(w http.ResponseWriter, r *http.Request, path, notice string) {
	path = keepFilter(r, path)
	if notice != "" {
		path = withQuery(path, "notice="+urlQuery(notice))
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// inform goes back to a page with a neutral notice (nothing changed, and that is no error: a cancel, GUI-19).
func inform(w http.ResponseWriter, r *http.Request, path, msg string) {
	http.Redirect(w, r, withQuery(keepFilter(r, path), "info="+urlQuery(msg)), http.StatusSeeOther)
}

// fail goes back to a page with an error: a refused form or an error of the node (the gallery review: a failure
// is not a green notice).
func fail(w http.ResponseWriter, r *http.Request, path, msg string) {
	http.Redirect(w, r, withQuery(keepFilter(r, path), "error="+urlQuery(msg)), http.StatusSeeOther)
}

// needRoot goes back to a page with the command of the offline root: a warning, the command apart.
func needRoot(w http.ResponseWriter, r *http.Request, path, cmd string) {
	http.Redirect(w, r, withQuery(keepFilter(r, path), "warn="+urlQuery(rootNote)+"&cmd="+urlQuery(rootCmd(cmd))),
		http.StatusSeeOther)
}

// filterParams are the query parameters of the filter of a list page (q, the state of the devices, the span of the
// audit, the removed users or services, the device of the settings).
var filterParams = []string{"q", "state", "since", "removed", "device"}

// listFilter are the parameters of a list page that an action keeps: the filter, the page and the row whose actions
// are open (plan 67 B5).
var listFilter = append(slices.Clone(filterParams), "page", "open")

// basePath matches the base of the pages (/s/<random>), before the path of a page.
var basePath = regexp.MustCompile(`^/s/[A-Za-z0-9_-]+$`)

// keepFilter adds the filter of the list page that sent the form to path, when path is that page without a query
// (GUI-07): an action from a filtered list goes back to the same filtered list, also after a review. The page comes
// from the Referer (the GUI sends it only to the same origin, Referrer-Policy same-origin), and only from a page of
// this host; only the parameters of the filter come back.
func keepFilter(r *http.Request, path string) string {
	if r == nil || path == "" || strings.ContainsAny(path, "?#") {
		return path
	}
	ref, err := url.Parse(r.Referer())
	if err != nil || ref.Host != r.Host || ref.RawQuery == "" {
		return path
	}
	if rest, ok := strings.CutSuffix(ref.Path, path); !ok || rest != "" && !basePath.MatchString(rest) {
		return path
	}
	q, keep := ref.Query(), url.Values{}
	for _, k := range listFilter {
		if v := q.Get(k); v != "" {
			keep.Set(k, v)
		}
	}
	if len(keep) == 0 {
		return path
	}
	return path + "?" + keep.Encode()
}

// withQuery adds the query q to path, before its anchor (/advanced#approvals): after the anchor, the browser takes
// the query as a part of the anchor, and the page does not show the message.
func withQuery(path, q string) string {
	path, anchor, hasAnchor := strings.Cut(path, "#")
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	path += sep + q
	if hasAnchor {
		path += "#" + anchor
	}
	return path
}

func urlQuery(s string) string { return template.URLQueryEscaper(s) }

// ---- This device

type devicePage struct {
	Forget    *forgetView // release 0.33: the second confirmation of "Forget network"
	ForgetAsk bool        // the form of "Forget network" is open (the tray)
	Status    *localv1.GetStatusResponse
	Access    devclient.Access // the network access of this device (plan 68 §4.5)
	Updates   []string         // the device features that this agent lacks (question 174)
	// Plan 79 §4.10: the causes of a restriction and the notices of the mode required (G-15: the text of a gatekeeper
	// has the label "not verified").
	Restrictions []string
	Certs        []certRow
	Exit         *exitView
	Debug        *debugLocal // the debug mode (release 0.17)
}

// forgetView is the offer to delete the state on this device only, after a self-revocation that no node took.
type forgetView struct {
	Network, Error, Statement string
}

type certRow struct {
	Kind, Addresses, Until, Left string
	InUse                        bool
}

type exitView struct {
	InUse, Mode, Selection string
	Words                  string // the mode and the selection in words (GUI review 0.54)
	Offered                []string
	Choices                []string // the selections that the user can make
	KillSwitch             bool
	KillSwitchNotEnforced  bool // S-248: the firewall mode off; the host admin enforces it
}

func (s *Server) devicePage(w http.ResponseWriter, r *http.Request) {
	if s.o.LoginOnly { // magrathea login -webauthn: only the login
		http.Redirect(w, r, "/login?next=/done", http.StatusSeeOther)
		return
	}
	s.renderDevice(w, r, nil)
}

// renderDevice renders the page "This device"; forget: the offer to delete the state on this device only (S-84: in
// the answer of the POST, not in a URL; the page does not refresh itself then).
func (s *Server) renderDevice(w http.ResponseWriter, r *http.Request, forget *forgetView) {
	d := s.base(r, "device", "This device")
	d.Refresh = refreshIf(forget == nil, refreshLive)
	var st *localv1.GetStatusResponse
	if err := s.local(r, func(ctx context.Context) (err error) { st, err = s.b.LocalStatus(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "status", err)
	}
	s.whoMu.Lock()
	viewer := s.who.GetLogin()
	s.whoMu.Unlock()
	p := &devicePage{Status: st, Access: devclient.AccessOf(st, s.o.Now().Local(), viewer), // plan 68 §4.5
		Updates: append(devfeature.Notices(st.GetUpdates(), st.GetUpdateRefused()),
			append(devclient.DocumentNotices(st, s.o.Now()),
				append(append(devclient.DebugNotices(st, s.o.Now()), devclient.ReportReadNotices(st, s.o.Now())...),
					append(devclient.ServiceNotices(st), devclient.OverlapNotices(st)...)...)...)...)} // plan 47, 61, 65; q534, q535
	p.Restrictions = devclient.RestrictionNotices(st, s.o.Now().Local())
	now := s.o.Now()
	for _, c := range st.GetCertificates() {
		until := time.UnixMilli(c.GetNotAfterMs())
		p.Certs = append(p.Certs, certRow{Kind: c.GetKind(), Addresses: strings.Join(c.GetAddresses(), " "),
			Until: until.Local().Format(time.DateTime), Left: short(until.Sub(now)), InUse: c.GetInUse()})
	}
	if e := st.GetExit(); e != nil && (e.GetMode() != "off" || len(e.GetExitNodes()) > 0) {
		v := &exitView{InUse: e.GetActive(), Mode: e.GetMode(), Selection: e.GetSelection(), Offered: e.GetExitNodes(),
			KillSwitch:            e.GetKillSwitch() && e.GetFirewallMode() != gateway.ModeOff,
			KillSwitchNotEnforced: e.GetKillSwitch() && e.GetFirewallMode() == gateway.ModeOff}
		if v.InUse == "" {
			v.InUse = "none"
			if e.GetReason() != "" {
				v.InUse += " (" + e.GetReason() + ")"
			}
		} else if e.GetFallBack() {
			v.InUse += " (" + gateway.FallBackText + ")"
		}
		if v.Selection == "" {
			v.Selection = "default"
		}
		v.Words = exitWords(v.Mode, v.Selection)
		v.Choices = append([]string{"default"}, e.GetExitNodes()...)
		if e.GetMode() != "required" {
			v.Choices = append(v.Choices, "off")
		}
		p.Exit = v
	}
	p.ForgetAsk = r.URL.Query().Get("forget") == "ask"
	p.Forget = forget
	if dbg, err := s.localDebug(r); err != nil {
		d.Error = addErr(d.Error, "debug mode", err)
	} else {
		p.Debug = dbg
		if !s.o.InApp { // plan 75: the app has its own screen
			dbg.Capture = s.localCapture(r)
		}
	}
	s.withBadge(r, d)
	d.Page = p
	s.pages.renderStatus(w, r, "device", d, http.StatusOK)
}

// exitWords says the exit mode of the admin and the selection of the user in words.
func exitWords(mode, selection string) string {
	m := map[string]string{"required": "The admin requires an exit node", "optional": "An exit node is optional",
		"off": "The admin turned the exit nodes off"}[mode]
	if m == "" {
		m = "Mode " + mode
	}
	sel := map[string]string{"default": "the default of the network", "off": "no exit node"}[selection]
	if sel == "" {
		sel = selection
	}
	return m + "; your selection: " + sel + "."
}

func (s *Server) exitPost(w http.ResponseWriter, r *http.Request) {
	sel := r.PostFormValue("selection")
	err := s.local(r, func(ctx context.Context) error { _, err := s.b.SetExit(ctx, sel); return err })
	if err != nil {
		fail(w, r, "/device", "Exit node: "+errText(err))
		return
	}
	redirect(w, r, "/device", "Exit node: "+sel+".")
}

// tunnelPost closes a tunnel of this device, or all but the ones to the server nodes (as magrathea tunnel close).
func (s *Server) tunnelPost(w http.ResponseWriter, r *http.Request) {
	peer, all := r.PostFormValue("peer"), r.PostFormValue("all") == "on"
	var closed []string
	names := map[string]string{} // the overlay addresses of the tunnels with the names of the peers
	err := s.local(r, func(ctx context.Context) (err error) {
		if st, err := s.b.LocalStatus(ctx); err == nil {
			for _, t := range st.GetTunnels() {
				for _, a := range t.GetOverlayAddresses() {
					names[a] = t.GetName()
				}
			}
		}
		closed, err = s.b.CloseTunnel(ctx, peer, all)
		return err
	})
	for i, c := range closed {
		if n := names[c]; n != "" && n != c {
			closed[i] = n + " (" + c + ")"
		}
	}
	switch {
	case err != nil:
		fail(w, r, "/device", "Reconnect: "+errText(err))
	case len(closed) == 0:
		redirect(w, r, "/device", "No tunnel to close (the tunnels to the server nodes stay).")
	default:
		redirect(w, r, "/device", "Closed: "+strings.Join(closed, ", ")+". The tunnel is built again at the next packet.")
	}
}

// forgetPost is "Forget network" (release 0.33, plan 41 §2.2): the typed name; when no node took the self-revocation,
// the device page offers the deletion on this device only (a second confirmation) and shows the text for an admin.
func (s *Server) forgetPost(w http.ResponseWriter, r *http.Request) {
	network := strings.TrimSpace(r.PostFormValue("network"))
	local := r.PostFormValue("local") == "on"
	var res *localv1.ForgetResponse
	err := s.doFor(r, 2*time.Minute, func(ctx context.Context) (err error) { res, err = s.b.Forget(ctx, network, local); return err })
	switch {
	case err != nil:
		fail(w, r, "/device", "Forget network: "+errText(err))
	case !res.GetDeleted():
		s.renderDevice(w, r, &forgetView{Network: network, Error: res.GetError(), Statement: res.GetStatement()})
	default:
		msg := "Deleted: the state of the network on this device. The agent starts again in the mode \"not joined\"."
		if res.GetRevoked() {
			msg = "Revoked: the device left the network. " + msg
		}
		if j := res.GetJoinFile(); j != "" {
			msg += " Root must delete the join file " + j + "."
		}
		if res.GetHostRulesStay() {
			msg += " " + gateway.HostRulesStayText
		}
		redirect(w, r, "/device", msg)
	}
}

// deviceLeft sends the self-revocation text of a device that forgot its network without a node (P-12).
func (s *Server) deviceLeft(w http.ResponseWriter, r *http.Request) {
	var already bool
	err := s.do(r, func(ctx context.Context) (err error) {
		already, err = s.b.SendLeave(ctx, r.PostFormValue("text"))
		return err
	})
	switch {
	case err != nil:
		fail(w, r, "/devices", "The self-revocation: "+errText(err))
	case already:
		fail(w, r, "/devices", "The device was revoked before: nothing changed.")
	default:
		redirect(w, r, "/devices", "Revoked: the device left the network.")
	}
}

// connectionPost connects or disconnects this device (release 0.33, ADR-0066).
func (s *Server) connectionPost(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("connected") == "on"
	err := s.local(r, func(ctx context.Context) error { return s.b.SetConnected(ctx, on) })
	switch {
	case err != nil:
		fail(w, r, "/device", "The connection: "+errText(err))
	case on:
		redirect(w, r, "/device", "Connected: the agent renews and gets the configuration, then Nebula starts.")
	default:
		redirect(w, r, "/device", "Disconnected: Nebula stopped; the agent does not contact the network until you "+
			"connect again (also after a reboot).")
	}
}

// ---- Login

type loginPage struct {
	Login    string
	Recovery bool
	Next     string
	Idps     []string // the identity providers (release 0.21)
	// IdpOnly: the user of this device can log in only with the IdP of the account (localcred.IdpOnly, as the TUI);
	// the page shows only that login and a link to the full form for another user.
	IdpOnly bool
	// Refused: the setting oidc.local_credentials refuses the local credentials of a user of an IdP (also passkeys);
	// else the user has none, and a passkey of the user still works (S-310).
	Refused bool
	Other   bool   // the full form for another user: the links of the form keep it
	User    string // the login that the user typed before a refused login (GUI-12)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "login", "Log in")
	d.Page = newLoginPage(d.Who, r.URL.Query().Get("recovery") == "1", safeNext(r.URL.Query().Get("next")),
		r.URL.Query().Get("other") == "1")
	s.pages.renderStatus(w, r, "login", d, http.StatusOK)
}

// newLoginPage is the login page for the user of who; other: the full form (another user of this device).
func newLoginPage(who *apiv1.WhoAmIResponse, recovery bool, next string, other bool) *loginPage {
	p := &loginPage{Login: who.GetLogin(), Recovery: recovery, Next: next, Idps: who.GetIdps(), Other: other}
	account := who.GetIdpAccount()
	if !other && slices.Contains(p.Idps, account) &&
		localcred.IdpOnly(account, who.GetLocalCredentials(), who.GetHasLocalCredentials()) {
		p.IdpOnly, p.Idps, p.Refused = true, []string{account}, who.GetLocalCredentials() == localcred.Refused
	}
	return p
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	password, code := r.PostFormValue("password"), r.PostFormValue("code")
	recovery := r.PostFormValue("recovery") == "1"
	user := strings.TrimSpace(r.PostFormValue("user")) // another user on this device (login -user; plan 55 §6)
	res := loginResult{notice: "Logged in."}
	err := s.do(r, func(ctx context.Context) error {
		who, err := s.b.WhoAmI(ctx)
		if err != nil && connect.CodeOf(err) != connect.CodeUnauthenticated {
			return err
		}
		login := who.GetLogin()
		if user != "" {
			login = user
		}
		if recovery {
			err = s.b.Login(ctx, login, password, "", code)
		} else {
			err = s.b.Login(ctx, login, password, code, "")
		}
		if err == nil {
			s.loggedIn(ctx)
			res = s.loginNotice(ctx) // plan 68 §4.6
		}
		if err == nil && s.o.OnLogin != nil {
			err = s.o.OnLogin()
		}
		return err
	})
	if s.o.LoginOnly && err == nil {
		next = "/done"
	}
	if err != nil {
		d := s.base(r, "login", "Log in")
		d.Error = "Login: " + errText(err)
		p := newLoginPage(d.Who, recovery, next, true)
		p.User = user
		d.Page = p
		s.pages.renderStatus(w, r, "login", d, http.StatusUnauthorized)
		return
	}
	redirect(w, r, res.path(next), res.notice)
}

// safeNext permits only a local path of the GUI (no open redirect).
func safeNext(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "/device"
	}
	return p
}

// localTime is the format of a time on each page: the local time (plan 67 B10, GUI-18).
func localTime(ms int64) string { return time.UnixMilli(ms).Local().Format(time.DateTime) }

func joinErr(a, b string) string {
	if a == "" {
		return b
	}
	return a + "\n" + b
}

// addErr adds the error of a load of what to the errors of a page (plan 67 B8, GUI-11): the text of errText, one
// line for each error; when no server node answers, one line for all loads.
func addErr(cur, what string, err error) string {
	if errtext.NoServerAnswer(err) {
		if strings.Contains(cur, errtext.NoServer) {
			return cur
		}
		return joinErr(cur, errText(err))
	}
	if what != "" {
		return joinErr(cur, what+": "+errText(err))
	}
	return joinErr(cur, errText(err))
}

// short formats a duration for a person: "27 h", "2 days 3 h", "12 min" (admin.DurationText); negative: "expired".
func short(d time.Duration) string {
	if d < 0 {
		return "expired"
	}
	return admin.DurationText(d)
}

var errNoLogin = errors.New("this needs a login")
