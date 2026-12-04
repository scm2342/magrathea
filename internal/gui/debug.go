package gui

// The debug mode (release 0.17, plans/29): on "This device" the user turns the debug session on or off; the page
// "Debug" lists the open sessions, runs the queries of a debugger and has the settings of the admin.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// debugScopes are the scopes of the debug mode, in the order of the page.
var debugScopes = []string{"state", "network", "logs", "metrics"}

// debugLocal is the section of "This device".
type debugLocal struct {
	On, MCP, MCPAlways bool
	Until, Service     string
	Scopes             string
	Queries            []debugQueryRow
}

type debugQueryRow struct {
	Time, Scope, Who, Result string
}

// localDebug reads the debug status of this device for the page "This device".
func (s *Server) localDebug(r *http.Request) (*debugLocal, error) {
	var st *localv1.GetDebugResponse
	if err := s.do(r, func(ctx context.Context) (err error) { st, err = s.b.LocalDebug(ctx); return err }); err != nil {
		return nil, err
	}
	v := &debugLocal{MCPAlways: st.GetMcpAlways(), MCP: st.GetMcp(), Scopes: strings.Join(st.GetScopes(), ", ")}
	if st.GetUntilMs() > 0 {
		v.On, v.Until = true, time.UnixMilli(st.GetUntilMs()).Local().Format(time.DateTime)
	} else if st.GetServerUntilMs() > s.o.Now().UnixMilli() {
		v.Service = time.UnixMilli(st.GetServerUntilMs()).Local().Format(time.DateTime)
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

// localDebugPost is the form of "This device": on (with the duration and the scopes), off, the MCP consent.
func (s *Server) localDebugPost(w http.ResponseWriter, r *http.Request) {
	req := &localv1.SetDebugRequest{}
	switch r.PostFormValue("action") {
	case "on":
		d, err := time.ParseDuration(r.PostFormValue("for"))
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
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	err := s.do(r, func(ctx context.Context) error { _, err := s.b.SetLocalDebug(ctx, req); return err })
	if err != nil {
		fail(w, r, "/device", "Debug mode: "+err.Error())
		return
	}
	redirect(w, r, "/device", "Debug mode: "+r.PostFormValue("action")+".")
}

// debugView is the page "Debug".
type debugView struct {
	Sessions  []debugSessionRow
	Debugger  bool // the role debugger: the queries
	Admin     bool // owner or admin: the settings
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
	if r.Method == http.MethodPost && v.Debugger {
		v.Answer, v.AnswerErr = s.debugQuery(r)
	}
	var rows []*apiv1.DebugSessionInfo
	if err := s.do(r, func(ctx context.Context) (err error) { rows, err = s.b.DebugSessions(ctx); return err }); err != nil {
		d.Error = joinErr(d.Error, "debug sessions: "+err.Error())
	}
	for _, x := range rows {
		v.Sessions = append(v.Sessions, debugSessionRow{Device: x.GetDevice(), ScopeList: x.GetScopes(), MCP: x.GetMcp(),
			Until: time.UnixMilli(x.GetUntilMs()).Local().Format(time.DateTime), Scopes: strings.Join(x.GetScopes(), ", ")})
	}
	d.Page = v
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "debug", d, http.StatusOK)
}

// debugQuery runs the query of the form and waits for the answer (less than the timeout of a call).
func (s *Server) debugQuery(r *http.Request) (*debugAnswer, string) {
	device, scope, level := r.PostFormValue("device"), r.PostFormValue("scope"), r.PostFormValue("level")
	if !slices.Contains(debugScopes, scope) {
		return nil, "scope " + scope
	}
	if scope != "logs" {
		level = ""
	}
	var ans *apiv1.GetDebugAnswerResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		ans, err = s.b.DebugQuery(ctx, device, scope, level, "", s.o.Timeout-2*time.Second)
		return err
	})
	if err != nil {
		return nil, err.Error()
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
		s.change(w, r, back, "Debug sessions in the network: "+onOff(on), "Off ends all open debug sessions.",
			admin.Op(&raftv1.SetDebugAllowed{Allowed: on}))
	case "session":
		name, on := strings.TrimSpace(r.PostFormValue("device")), r.PostFormValue("on") == "on"
		var hosts []*apiv1.Device
		if err := s.do(r, func(ctx context.Context) (err error) { hosts, err = s.b.Hosts(ctx); return err }); err != nil {
			fail(w, r, back, "Debug session: "+err.Error())
			return
		}
		i := slices.IndexFunc(hosts, func(h *apiv1.Device) bool { return h.GetName() == name && !h.GetServerNode() })
		if i < 0 {
			fail(w, r, back, "Debug session: no device "+name)
			return
		}
		o := &raftv1.SetDebugSession{DeviceId: hosts[i].GetId()}
		if on {
			d, err := time.ParseDuration(r.PostFormValue("for"))
			if err != nil {
				fail(w, r, back, "Debug session: the duration "+r.PostFormValue("for"))
				return
			}
			o.UntilMs, o.Mcp = s.o.Now().Add(d).UnixMilli(), r.PostFormValue("mcp") == "on"
			for _, sc := range debugScopes {
				if r.PostFormValue("scope-"+sc) == "on" {
					o.Scopes = append(o.Scopes, sc)
				}
			}
		}
		s.change(w, r, back, "The debug session of "+name+": "+onOff(on),
			"Only for a device of a profile that permits it (debug permitted).", admin.Op(o))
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
	}
}
