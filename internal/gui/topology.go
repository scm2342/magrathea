package gui

// The page Topology (release 0.25, plan 34, level 2): the intended topology as an SVG drawing of the server (no script
// library: the CSP of the GUI), the hosts of each group, and the explanation of the path between two hosts.

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/topology"
)

type topologyView struct {
	Map     *topology.Map
	SVG     template.HTML
	Hosts   []string // the names for the form
	From    string
	To      string
	Proto   string
	Port    string
	Explain *apiv1.ExplainReachabilityResponse
	ExplErr string
	Paths   []string      // the live paths (level 3), with the filter
	LiveSVG template.HTML // the graph of the live paths (level 4)
	TooMany bool          // the graph has too many hosts: a filter is necessary
	Focus   string        // the filter: the paths of this host
	Group   string        // the filter: the paths of the hosts of this group
	Groups  []string      // the names for the filter
	Filter  bool          // a filter is set
	Reports bool
	History string
	Admin   bool
}

func (s *Server) topologyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /topology", s.topologyPage)
	mux.HandleFunc("POST /topology/paths", s.pathSettings)
}

// pathSettings sets the reports of the devices and the history (as admin paths reports; high when on, ADR-0056).
func (s *Server) pathSettings(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("on") == "on"
	var history time.Duration
	if h := strings.TrimSpace(r.PostFormValue("history")); h != "" && h != "0" {
		d, err := admin.ParseDuration(h)
		if err != nil {
			fail(w, r, "/topology", "The history: "+h+" (for example 24h or 2d; at most 7 days)")
			return
		}
		history = d
	}
	hist := "no history"
	if history > 0 {
		hist = "history " + admin.DurationText(history)
	}
	s.change(w, r, "/topology", "Apply", "The live paths: the reports of the devices "+onOff(on)+", "+hist,
		"On: each device reports the paths of its tunnels (who talks to whom; not verified). Off deletes the reports.",
		admin.Op(&raftv1.SetPathReports{On: on, HistoryMs: history.Milliseconds()}))
}

func (s *Server) topologyPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "topology", "Topology")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/topology", http.StatusSeeOther)
		return
	}
	if !canRead(d.Who.GetRoles()) {
		fail(w, r, "/device", "Your roles can not read the network.")
		return
	}
	v := &topologyView{}
	var nodes *apiv1.ListNodesResponse
	var hosts []*apiv1.Device
	var groups []*apiv1.Group
	var routes []*apiv1.Route
	var exits *apiv1.ListExitNodesResponse
	var services *apiv1.ListDeviceServicesResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		sv, err := s.b.DeviceServices(ctx, false) // plan 61 §10
		if _, err = admin.ServiceIdentitiesOf(sv, err, ""); err != nil {
			return err
		}
		services = sv
		if nodes, err = s.b.Nodes(ctx); err != nil {
			return err
		}
		if hosts, err = s.b.Hosts(ctx); err != nil {
			return err
		}
		if groups, err = s.b.Groups(ctx); err != nil {
			return err
		}
		if routes, err = s.b.Routes(ctx); err != nil {
			return err
		}
		exits, err = s.b.ExitNodes(ctx)
		return err
	})
	if err != nil {
		d.Error = addErr(d.Error, "topology", err)
	} else {
		v.Map = topology.Build(nodes, hosts, groups, routes, exits)
		v.Map.AddDeviceServices(services)
		v.SVG = template.HTML(v.Map.SVG()) // the names are escaped in the SVG
		for _, h := range hosts {
			if h.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED {
				v.Hosts = append(v.Hosts, h.GetName())
			}
		}
	}
	var paths *apiv1.ListPathsResponse
	if err := s.do(r, func(ctx context.Context) (err error) { paths, err = s.b.Paths(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "live paths", err)
	}
	now := s.o.Now()
	q := r.URL.Query()
	f := topology.Filter{Host: strings.TrimSpace(q.Get("focus")), Group: strings.TrimSpace(q.Get("group"))}
	v.Focus, v.Group, v.Filter = f.Host, f.Group, !f.Empty()
	if v.Map != nil {
		for _, g := range v.Map.Groups {
			v.Groups = append(v.Groups, g.Name)
		}
		if len(v.Map.Ungrouped) > 0 {
			v.Groups = append(v.Groups, "(no group)")
		}
	}
	live := topology.FilterPaths(paths.GetPaths(), v.Map, f)
	for _, p := range live {
		v.Paths = append(v.Paths, admin.LivePathText(p, now))
	}
	g := topology.Live(live, v.Map, now)
	v.TooMany = g.TooMany
	v.LiveSVG = template.HTML(g.SVG(func(host string) string { // the names are escaped in the SVG
		l := url.Values{"focus": {host}}
		if f.Group != "" {
			l.Set("group", f.Group)
		}
		return "?" + l.Encode() + "#live"
	}))
	v.Reports, v.History = paths.GetReports(), admin.DurationInput(time.Duration(paths.GetHistoryMs())*time.Millisecond)
	v.Admin = hasAny(d.Who.GetRoles(), "owner", "admin")
	// The live paths: the server nodes read their tunnels each minute (GUI-05), so the page comes again each minute.
	d.Refresh = refreshSlow
	v.From, v.To, v.Proto, v.Port = q.Get("from"), q.Get("to"), q.Get("proto"), q.Get("port")
	if v.Proto == "" {
		v.Proto = "tcp"
	}
	if v.From != "" && v.To != "" { // the path explanation (as admin policy explain)
		port, _ := strconv.ParseUint(v.Port, 10, 16)
		if err := s.do(r, func(ctx context.Context) (err error) {
			v.Explain, err = s.b.Explain(ctx, strings.TrimSpace(v.From), strings.TrimSpace(v.To), v.Proto, uint32(port))
			return err
		}); err != nil {
			v.ExplErr = err.Error()
		}
	}
	d.Page = v
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "topology", d, http.StatusOK)
}
