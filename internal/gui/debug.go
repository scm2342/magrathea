package gui

// The debug mode (release 0.17, plans/29): on "This device" the user turns the debug session on or off; the page
// "Debug" lists the open sessions, runs the queries of a debugger and has the settings of the admin.

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devclient"
)

// debugScopes are the scopes of the debug mode, in the order of the page.
var debugScopes = []string{"state", "network", "logs", "metrics"}

// debugLocal is the section of "This device".
type debugLocal struct {
	On, MCP, MCPAlways bool
	Until, Service     string
	Scopes             string
	Queries            []debugQueryRow
	// Release 0.40 (plan 47 §6.1): the session of an admin under the debug grant (its end and the admin), the grant
	// of this device in words, and the end of the pause.
	AdminUntil, Admin string
	// AdminNoUserEnd (plan 65 §5): only the withdrawal of the grant ends the session of the admin (no "End now").
	AdminNoUserEnd bool
	Grant, Pause   string
	GrantID        string // S-190: withdraw the grant of this device without the list of a node
	// The local consent for the sessions of an admin on a service device (debug service on|off; plan 55 §6):
	// "" off, else the scopes and the end.
	ServiceConsent string
	// Capture is the local diagnostic capture (plan 75); nil: not in this frontend.
	Capture *captureView
}

type debugQueryRow struct {
	Time, Scope, Who, Result string
}

// localDebug reads the debug status of this device for the page "This device".
func (s *Server) localDebug(r *http.Request) (*debugLocal, error) {
	var st *localv1.GetDebugResponse
	if err := s.local(r, func(ctx context.Context) (err error) { st, err = s.b.LocalDebug(ctx); return err }); err != nil {
		return nil, err
	}
	v := &debugLocal{MCPAlways: st.GetMcpAlways(), MCP: st.GetMcp(), Scopes: strings.Join(st.GetScopes(), ", ")}
	now := s.o.Now()
	switch {
	case st.GetAdminUntilMs() > now.UnixMilli():
		v.AdminUntil, v.Admin = "until "+devclient.DebugEnd(st.GetAdminUntilMs()), st.GetAdmin()
		if st.GetAdminUntilMs() == math.MaxInt64 {
			v.AdminUntil = "without an end"
		}
		v.AdminNoUserEnd = st.GetGrant().GetLimits().GetNoUserEnd()
	case st.GetUntilMs() > 0:
		v.On, v.Until = true, time.UnixMilli(st.GetUntilMs()).Local().Format(time.DateTime)
	case st.GetServerUntilMs() > now.UnixMilli() && st.GetGrant() == nil:
		v.Service = time.UnixMilli(st.GetServerUntilMs()).Local().Format(time.DateTime)
	}
	if g := st.GetGrant(); g != nil {
		v.Grant, v.GrantID = grantWords(g), g.GetDocumentId()
	}
	if st.GetService() {
		scopes := strings.Join(st.GetServiceScopes(), ", ")
		if scopes == "" {
			scopes = "all scopes"
		}
		v.ServiceConsent = "on (" + scopes + ", no end)"
		if u := st.GetServiceUntilMs(); u > 0 {
			v.ServiceConsent = "on (" + scopes + ", until " + time.UnixMilli(u).Local().Format(time.DateTime) + ")"
		}
	}
	if p := st.GetPauseUntilMs(); p > now.UnixMilli() {
		v.Pause = time.UnixMilli(p).Local().Format(time.DateTime)
	}
	for _, q := range st.GetQueries() {
		who := q.GetDebugger()
		if q.GetOrigin() != "" {
			who += " through " + q.GetOrigin()
		}
		res := "answered"
		switch {
		case q.GetError() != "" && q.GetAnsweredMs() == 0:
			res = "not sent: " + q.GetError()
		case q.GetError() != "":
			res = "refused: " + q.GetError()
		}
		v.Queries = append(v.Queries, debugQueryRow{Time: time.UnixMilli(q.GetTimeMs()).Local().Format(time.DateTime),
			Scope: q.GetScope(), Who: who, Result: res})
	}
	return v, nil
}

// grantWords is a debug grant and its limits in words.
func grantWords(g *localv1.LocalGrant) string {
	l := g.GetLimits()
	mcp := "no MCP"
	if l.GetMcp() {
		mcp = "MCP permitted"
	}
	out := fmt.Sprintf("%q version %d: %s, scopes %s, %s", g.GetTitle(), g.GetVersion(), devclient.GrantLimitWords(l),
		strings.Join(l.GetScopes(), ", "), mcp)
	if g.GetEndMs() > 0 {
		out += ", until " + time.UnixMilli(g.GetEndMs()).Local().Format(time.DateTime)
	}
	return out
}

// grantPage is the page "Debug grant" (release 0.40, plan 47 §6.1): the grant of the network for this device, its
// text as a text node, and accept or withdraw.
type grantPage struct {
	Grants  []grantRow
	Offline bool // the list of a node failed: the withdrawal by the type (S-225)
}

type grantRow struct {
	ID, Title, Text, Hash, State string
	Version                      uint32
	Accepted                     bool
	Kind                         string // what the grant permits (plan 47 §6)
	Device                       bool   // a version of this device (the carrier grant, the locked settings)
}

// grantKinds explain the types of the grants of a device (plan 47 §6.1 to §6.3).
var grantKinds = map[string]string{
	"debug-grant": "Debug grant: an owner or an admin can start a debug session on this device without you, in its " +
		"limits. This device shows each session, and you can end it at each time.",
	"carrier": "Carrier grant: this device carries the traffic of others as a subnet gateway or an exit node. Without " +
		"the grant, it does not; the withdrawal stops the roles at once.",
	"locked-settings": "Locked settings: the admin fixes some settings of this device. Without the grant, you can change " +
		"them; a required grant restricts the device after the grace period.",
	"reporting": "Reporting grant: this device sends the data classes of the text to the server nodes of the network on " +
		"a schedule. Without the grant, it sends nothing; a required grant restricts the device after the grace period, " +
		"and at once after a withdrawal.",
}

func (s *Server) grantRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /device/grant", s.grantPageGet)
	mux.HandleFunc("POST /device/grant", s.grantPost)
}

func (s *Server) grantPageGet(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "device", "Grants of this device")
	var gs []*localv1.LocalGrant
	p := &grantPage{}
	if err := s.local(r, func(ctx context.Context) (err error) { gs, err = s.b.LocalGrants(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "grants", err)
		p.Offline = true // S-225: the withdrawal of the local copies by their type, without a node
	}
	for _, g := range gs {
		typ := g.GetType()
		if typ == "" {
			typ = "debug-grant"
		}
		row := grantRow{ID: g.GetDocumentId(), Title: g.GetTitle(), Text: g.GetText(), Hash: hex.EncodeToString(g.GetHash()),
			Version: g.GetVersion(), Accepted: g.GetAcceptedMs() > 0, State: "not accepted on this device",
			Kind: grantKinds[typ], Device: typ != "debug-grant" && typ != "reporting"}
		if row.Device && len(g.GetHash()) == 0 {
			row.State = "this device has no roles or locks of it now"
		}
		if row.Accepted {
			row.State = "accepted on this device at " + time.UnixMilli(g.GetAcceptedMs()).Local().Format(time.DateTime)
			if g.GetEndMs() > 0 {
				row.State += ", until " + time.UnixMilli(g.GetEndMs()).Local().Format(time.DateTime)
			}
		}
		p.Grants = append(p.Grants, row)
	}
	d.Page = p
	s.pages.renderStatus(w, r, "grant", d, http.StatusOK)
}

// grantPost accepts the version with the hash of the form (the version that the page showed), or withdraws the grant.
func (s *Server) grantPost(w http.ResponseWriter, r *http.Request) {
	hash, err := hex.DecodeString(r.PostFormValue("hash"))
	accept := r.PostFormValue("action") == "accept"
	if err != nil || (!accept && r.PostFormValue("action") != "withdraw") {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := s.local(r, func(ctx context.Context) error {
		_, err := s.b.SetLocalGrant(ctx, r.PostFormValue("id"), hash, accept)
		return err
	}); err != nil {
		fail(w, r, "/device/grant", "Grant: "+errText(err))
		return
	}
	redirect(w, r, "/device", "Grant: "+map[bool]string{true: "accepted", false: "withdrawn"}[accept]+".")
}

// localDebugPost is the form of "This device": on (with the duration and the scopes), off, the MCP consent.
func (s *Server) localDebugPost(w http.ResponseWriter, r *http.Request) {
	req := &localv1.SetDebugRequest{}
	switch r.PostFormValue("action") {
	case "on":
		d, err := admin.ParseDuration(r.PostFormValue("for"))
		if err != nil {
			fail(w, r, "/device", "Debug mode: the duration "+r.PostFormValue("for"))
			return
		}
		req.On, req.ForMs, req.Mcp = true, d.Milliseconds(), r.PostFormValue("mcp") == "on"
		for _, sc := range debugScopes {
			if r.PostFormValue("scope-"+sc) == "on" {
				req.Scopes = append(req.Scopes, sc)
			}
		}
		if len(req.Scopes) == 0 {
			fail(w, r, "/device", "Debug mode: select at least one scope.")
			return
		}
	case "off":
	case "mcp-always":
		req.McpAlways = onOff(r.PostFormValue("on") == "on")
	case "service-on": // debug service on [-scope] [-for] (plan 55 §6): default state, no end
		d, err := parseDuration(r.PostFormValue("service-for"), 0)
		if err != nil {
			fail(w, r, "/device", "Debug mode: the end of the consent "+r.PostFormValue("service-for"))
			return
		}
		req.Service, req.ForMs = "on", d.Milliseconds()
		for _, sc := range debugScopes {
			if r.PostFormValue("service-scope-"+sc) == "on" {
				req.Scopes = append(req.Scopes, sc)
			}
		}
		if len(req.Scopes) == 0 {
			req.Scopes = []string{"state"}
		}
	case "service-off":
		req.Service = "off"
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	err := s.local(r, func(ctx context.Context) error { _, err := s.b.SetLocalDebug(ctx, req); return err })
	if err != nil {
		fail(w, r, "/device", "Debug mode: "+errText(err))
		return
	}
	redirect(w, r, "/device", debugNotice(req))
}

// noDevice is the error of a form with a device name that is not a device (GUI review 0.54, R1 M6).
func noDevice(what, name string) string {
	if name == "" {
		return what + ": give the name of a device; nothing changed."
	}
	return what + ": no device has the name " + strconv.Quote(name) + "; nothing changed."
}

// debugNotice is the notice after a change of the debug mode of this device: a text for each action (GUI review
// 0.54, R1 H2), not the name of the action of the form.
func debugNotice(req *localv1.SetDebugRequest) string {
	end := func(ms int64) string {
		if ms <= 0 {
			return "no end"
		}
		return "for " + duration(ms)
	}
	switch {
	case req.GetOn():
		return "Debug mode: on " + end(req.GetForMs()) + ", scopes " + strings.Join(req.GetScopes(), ", ") + "."
	case req.GetMcpAlways() == "on":
		return "Debug mode: MCP sessions are always permitted on this device."
	case req.GetMcpAlways() == "off":
		return "Debug mode: MCP sessions are no longer always permitted on this device."
	case req.GetService() == "on":
		return "Debug mode: the consent for the sessions of an admin is given (" + end(req.GetForMs()) + ", scopes " +
			strings.Join(req.GetScopes(), ", ") + ")."
	case req.GetService() == "off":
		return "Debug mode: the consent for the sessions of an admin ended."
	}
	return "Debug mode: off."
}

// debugView is the page "Debug".
type debugView struct {
	Sessions  []debugSessionRow
	Debugger  bool   // the role debugger: the queries
	Admin     bool   // owner or admin: the settings
	Allowed   string // the debug sessions of the network: on, off, not known
	Answer    *debugAnswer
	AnswerErr string
}

type debugSessionRow struct {
	Device, Until, Scopes string
	ScopeList             []string
	MCP                   bool
}

type debugAnswer struct {
	Device, Scope, Time, Data, Compare string
}

func hasAny(roles []string, want ...string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(want, r) })
}

// debugPage shows the open debug sessions; with a query (POST), also its answer.
func (s *Server) debugPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "debug", "Debug")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/debug", http.StatusSeeOther)
		return
	}
	roles := d.Who.GetRoles()
	if !canRead(roles) && !hasAny(roles, "debugger") {
		fail(w, r, "/device", "Your roles can not read the network.")
		return
	}
	v := &debugView{Debugger: hasAny(roles, "debugger"), Admin: hasAny(roles, "owner", "admin")}
	if v.Admin {
		v.Allowed = s.debugAllowedText(r)
	}
	if r.Method == http.MethodPost && v.Debugger {
		v.Answer, v.AnswerErr = s.debugQuery(r)
	}
	var rows []*apiv1.DebugSessionInfo
	if err := s.do(r, func(ctx context.Context) (err error) { rows, err = s.b.DebugSessions(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "debug sessions", err)
	}
	for _, x := range rows {
		v.Sessions = append(v.Sessions, debugSessionRow{Device: x.GetDevice(), ScopeList: x.GetScopes(), MCP: x.GetMcp(),
			Until: devclient.DebugEnd(x.GetUntilMs()), Scopes: strings.Join(x.GetScopes(), ", ")})
	}
	d.Page = v
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "debug", d, http.StatusOK)
}

// debugWait and debugWaitMax are the default and the longest time to wait for the answer of the device (admin
// debug -wait).
const (
	debugWait    = 60 * time.Second
	debugWaitMax = 2 * time.Minute
)

// debugQuery runs the query of the form and waits for the answer.
func (s *Server) debugQuery(r *http.Request) (*debugAnswer, string) {
	device, scope, level := r.PostFormValue("device"), r.PostFormValue("scope"), r.PostFormValue("level")
	if !slices.Contains(debugScopes, scope) {
		return nil, "scope " + scope
	}
	wait, err := parseDuration(r.PostFormValue("wait"), debugWait)
	if err != nil || wait <= 0 || wait > debugWaitMax {
		return nil, "the time to wait: a duration such as 30s, at most 2m"
	}
	if scope != "logs" {
		level = ""
	}
	// Plan 67 B3 (GUI-20): the query waits outside the lock of the calls (as Monitor), so that the other pages do not
	// wait for the device.
	ctx, cancel := context.WithTimeout(r.Context(), wait+s.o.Timeout)
	defer cancel()
	ans, err := s.b.DebugQuery(ctx, device, scope, level, "", wait)
	if err != nil {
		return nil, errText(err)
	}
	if ans.GetError() != "" {
		return nil, "the device refused the query: " + ans.GetError()
	}
	a := &debugAnswer{Device: device, Scope: scope, Data: string(ans.GetData()),
		Time: time.UnixMilli(ans.GetTimeMs()).Local().Format(time.DateTime)}
	if scope == "state" && ans.GetExpectedConfigVersion() > 0 {
		a.Compare = fmt.Sprintf("The server node compiled configuration version %d (hash %x) for the device.",
			ans.GetExpectedConfigVersion(), ans.GetExpectedConfigHash())
	}
	return a, ""
}

// debugSettings is the debug session of a service device, and the switch of the network (changes with a review).
func (s *Server) debugSettings(w http.ResponseWriter, r *http.Request) {
	const back = "/debug"
	switch r.PathValue("what") {
	case "allowed":
		on := r.PostFormValue("on") == "on"
		if !on && r.PostFormValue("on") != "off" {
			fail(w, r, back, "Debug sessions in the network: choose on or off; nothing changed.")
			return
		}
		note := "Admins and users can start debug sessions in the limits of the profiles and of the debug grants."
		if !on {
			note = "Off ends all open debug sessions."
		}
		s.change(w, r, back, turn(on), "Debug sessions in the network: "+onOff(on), note,
			admin.Op(&raftv1.SetDebugAllowed{Allowed: on}))
	case "session":
		name, on := strings.TrimSpace(r.PostFormValue("device")), r.PostFormValue("on") == "on"
		var hosts []*apiv1.Device
		if err := s.do(r, func(ctx context.Context) (err error) { hosts, err = s.b.Hosts(ctx); return err }); err != nil {
			fail(w, r, back, "Debug session: "+errText(err))
			return
		}
		i := slices.IndexFunc(hosts, func(h *apiv1.Device) bool { return h.GetName() == name && !h.GetServerNode() })
		if i < 0 {
			fail(w, r, back, noDevice("Debug session", name))
			return
		}
		o := &raftv1.SetDebugSession{DeviceId: hosts[i].GetId()}
		if on {
			o.UntilMs = math.MaxInt64 // plan 65 §5: "no end", under a debug grant that permits it
			if f := r.PostFormValue("for"); f != "no-end" {
				d, err := admin.ParseDuration(f)
				if err != nil {
					fail(w, r, back, "Debug session: the duration "+f)
					return
				}
				o.UntilMs = s.o.Now().Add(d).UnixMilli()
			}
			o.Mcp = r.PostFormValue("mcp") == "on"
			for _, sc := range debugScopes {
				if r.PostFormValue("scope-"+sc) == "on" {
					o.Scopes = append(o.Scopes, sc)
				}
			}
		}
		s.change(w, r, back, turn(on), "The debug session of "+name+": "+onOff(on),
			"Only for a device of a profile that permits it (debug permitted), or a device of a user in the limits of "+
				"the debug grant that it accepted.", admin.Op(o))
	default:
		http.Error(w, "unknown setting", http.StatusBadRequest)
	}
}

func (s *Server) debugRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /debug", s.debugPage)
	mux.HandleFunc("POST /debug", s.debugPage)
	mux.HandleFunc("POST /debug/settings/{what}", s.debugSettings)
	if !s.o.InApp { // plan 46: the debug mode of this device is in the tab Settings of the app
		mux.HandleFunc("POST /device/debug", s.localDebugPost)
		mux.HandleFunc("POST /device/capture", s.localCapturePost)          // plan 75
		mux.HandleFunc("POST /device/capture/export", s.localCaptureExport) // plan 75
		s.grantRoutes(mux)
		s.localSettingsRoutes(mux) // plan 55 §6
		s.localServicesRoutes(mux) // plan 61 §8
	}
}
