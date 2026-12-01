package gui

// The page Topology (release 0.25, plan 34, level 2): the intended topology as an SVG drawing of the server (no script
// library: the CSP of the GUI), the hosts of each group, and the explanation of the path between two hosts.

import (
	"context"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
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
}

func (s *Server) topologyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /topology", s.topologyPage)
}

func (s *Server) topologyPage(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "topology", "Topology")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/topology", http.StatusSeeOther)
		return
	}
	if !canRead(d.Who.GetRoles()) {
		redirect(w, r, "/device", "Your roles can not read the network.")
		return
	}
	v := &topologyView{}
	var nodes *apiv1.ListNodesResponse
	var hosts []*apiv1.Device
	var groups []*apiv1.Group
	var routes []*apiv1.Route
	var exits *apiv1.ListExitNodesResponse
	err := s.do(r, func(ctx context.Context) (err error) {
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
		d.Error = joinErr(d.Error, "topology: "+err.Error())
	} else {
		v.Map = topology.Build(nodes, hosts, groups, routes, exits)
		v.SVG = template.HTML(v.Map.SVG()) // the names are escaped in the SVG
		for _, h := range hosts {
			if h.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED {
				v.Hosts = append(v.Hosts, h.GetName())
			}
		}
	}
	q := r.URL.Query()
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
	s.pages.renderStatus(w, r, "topology", d, http.StatusOK)
}
