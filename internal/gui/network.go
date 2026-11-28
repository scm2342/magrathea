package gui

// The daily admin pages of release 0.16 (plans/29, question 157): the functions that were only in the CLI. Each form
// builds the operations of the CLI command and shows the review (s.change); the server checks each change again.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

func (s *Server) networkRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /dns", s.listPage("dns", "DNS records"))
	mux.HandleFunc("POST /dns", s.dnsAdd)
	mux.HandleFunc("POST /dns/{id}/remove", s.dnsRemove)
	mux.HandleFunc("GET /routes", s.listPage("routes", "Routes"))
	mux.HandleFunc("POST /routes", s.routePut)
	mux.HandleFunc("POST /routes/{id}/remove", s.routeRemove)
	mux.HandleFunc("GET /exits", s.listPage("exits", "Exit nodes"))
	mux.HandleFunc("POST /exits", s.exitPut)
	mux.HandleFunc("POST /exits/{id}/remove", s.exitRemove)
	mux.HandleFunc("POST /offers", s.offerSet)
}

// fetchNetwork gets the data of the daily admin pages.
func (s *Server) fetchNetwork(ctx context.Context, page string, l *lists) error {
	var err error
	switch page {
	case "dns":
		l.zone, l.dns, err = s.b.DNSRecords(ctx)
	case "routes":
		l.routes, err = s.b.Routes(ctx)
	case "exits":
		if l.exits, err = s.b.ExitNodes(ctx); err != nil {
			return err
		}
		if l.profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		l.groups, err = s.b.Groups(ctx)
	}
	return err
}

// networkRows makes the rows of the daily admin pages.
func (s *Server) networkRows(page string, l *lists, v *listView) {
	switch page {
	case "dns":
		v.Columns, v.Empty = []string{"Name", "Type", "Value", "TTL"}, "No admin records. Each host has its automatic name."
		if l.zone != "" {
			v.Intro = "Zone " + l.zone + ": the names are relative to the zone (gitlab is gitlab." + l.zone + ")."
		}
		for _, r := range l.dns {
			row := listRow{ID: r.GetId(), Cells: []string{r.GetName(), r.GetType(), r.GetValue(), fmt.Sprintf("%d s", r.GetTtlS())},
				Details: details(r), Kind: "dns"}
			if r.GetHides() != "" {
				row.Cells[0] += " (hides the automatic name " + r.GetHides() + ")"
				row.Class = "warn"
			}
			v.Rows = append(v.Rows, row)
		}
	case "exits":
		exitRows(l, v)
	case "routes":
		v.Columns, v.Empty = []string{"Name", "Networks", "Mode", "Gateways"}, "No routes."
		v.Hosts = hostNames(l.devices)
		for _, rt := range l.routes {
			mode := "NAT"
			if rt.GetRouted() {
				mode = "routed"
			}
			if rt.GetSiteConnections() {
				mode += ", new connections from the site"
			}
			var gws, edit []string
			for _, g := range rt.GetGateways() {
				gws = append(gws, fmt.Sprintf("%s (weight %d, %s)", g.GetDeviceName(), g.GetWeight(), g.GetState()))
				edit = append(edit, fmt.Sprintf("%s:%d", g.GetDeviceName(), g.GetWeight()))
			}
			v.Rows = append(v.Rows, listRow{ID: rt.GetId(), Cells: []string{rt.GetName(), strings.Join(rt.GetCidrs(), ", "),
				mode, dash(strings.Join(gws, ", "))}, Details: details(rt), Kind: "route",
				Fields: map[string]string{"name": rt.GetName(), "cidrs": strings.Join(rt.GetCidrs(), ","),
					"gateways": strings.Join(edit, ",")},
				Checks: map[string]bool{"routed": rt.GetRouted(), "site": rt.GetSiteConnections()}})
		}
	}
}

// fields splits a list of a form: separated by commas or spaces.
func fields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// exitRows are the exit nodes and the offers of the profiles and groups (as magrathea admin exit list).
func exitRows(l *lists, v *listView) {
	v.Columns, v.Empty = []string{"Name", "Kind", "Host or offer", "State"}, "No exit nodes and no offers."
	v.Hosts = hostNames(l.devices)
	for _, p := range l.profiles {
		v.Profiles = append(v.Profiles, p.GetName())
	}
	for _, g := range l.groups {
		v.Groups = append(v.Groups, g.GetName())
	}
	for _, e := range l.exits.GetExitNodes() {
		kind := "exit node on a device"
		if e.GetServerNode() {
			kind = "exit node on a server node"
		}
		v.Exits = append(v.Exits, e.GetName())
		v.Rows = append(v.Rows, listRow{ID: e.GetId(), Cells: []string{e.GetName(), kind, e.GetDeviceName(), e.GetState()},
			Details: details(e), Kind: "exit", Fields: map[string]string{"name": e.GetName(), "host": e.GetDeviceName()}})
	}
	for _, o := range l.exits.GetOffers() {
		desc := o.GetMode()
		if len(o.GetExitNodes()) > 0 {
			desc += ": " + strings.Join(o.GetExitNodes(), ", ")
		}
		desc += ", kill switch " + o.GetKillSwitch()
		if o.GetBlockLocalNetwork() {
			desc += ", the local network through the exit node"
		}
		if o.GetPriority() != 0 {
			desc += fmt.Sprintf(", priority %d", o.GetPriority())
		}
		v.Rows = append(v.Rows, listRow{ID: o.GetTargetKind() + "-" + o.GetTargetId(), Cells: []string{o.GetTargetName(),
			"offer of the " + o.GetTargetKind(), desc, "-"}, Details: details(o), Kind: "offer",
			Fields: map[string]string{"kind": o.GetTargetKind(), "target": o.GetTargetName(), "mode": o.GetMode(),
				"exits": strings.Join(o.GetExitNodes(), ","), "kill": o.GetKillSwitch(), "priority": fmt.Sprint(o.GetPriority())},
			Checks: map[string]bool{"block": o.GetBlockLocalNetwork()}})
	}
}

// exitPut adds or changes an exit node (as magrathea admin exit put).
func (s *Server) exitPut(w http.ResponseWriter, r *http.Request) {
	const back = "/exits"
	name, host := strings.TrimSpace(r.PostFormValue("name")), strings.TrimSpace(r.PostFormValue("host"))
	if name == "" || host == "" {
		redirect(w, r, back, "An exit node needs a name and a device or server node; nothing changed.")
		return
	}
	var list *apiv1.ListExitNodesResponse
	var hosts []*apiv1.Device
	err := s.do(r, func(ctx context.Context) (err error) {
		if list, err = s.b.ExitNodes(ctx); err != nil {
			return err
		}
		hosts, err = s.b.Hosts(ctx)
		return err
	})
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	device, node, ok := hostRef(hosts, host)
	if !ok {
		redirect(w, r, back, "No device or server node "+host+"; nothing changed.")
		return
	}
	op := &raftv1.PutExitNode{Name: name, DeviceId: device, NodeId: node}
	title := "Add the exit node " + name
	for _, e := range list.GetExitNodes() {
		if e.GetName() == name {
			op.Id, title = e.GetId(), "Change the exit node "+name
		}
	}
	if op.Id == "" {
		if op.Id, err = s.b.NewID(ids.ExitNode); err != nil {
			redirect(w, r, back, err.Error())
			return
		}
	}
	s.change(w, r, back, title, "Allow its use in the policy (exit:"+name+") and offer it to profiles or groups.", admin.Op(op))
}

// exitRemove removes an exit node.
func (s *Server) exitRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/exits"
	var list *apiv1.ListExitNodesResponse
	if err := s.do(r, func(ctx context.Context) (err error) { list, err = s.b.ExitNodes(ctx); return err }); err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	for _, e := range list.GetExitNodes() {
		if e.GetId() == r.PathValue("id") {
			s.change(w, r, back, "Remove the exit node "+e.GetName(), "", admin.Op(&raftv1.DeleteExitNode{Id: e.GetId()}))
			return
		}
	}
	redirect(w, r, back, "No exit node "+r.PathValue("id")+".")
}

// offerSet sets or clears the exit node offer of a profile or a group (as magrathea admin exit offer).
func (s *Server) offerSet(w http.ResponseWriter, r *http.Request) {
	const back = "/exits"
	kind, target, mode := r.PostFormValue("kind"), strings.TrimSpace(r.PostFormValue("target")), r.PostFormValue("mode")
	clear := r.PostFormValue("clear") != ""
	kill := r.PostFormValue("kill")
	if kill == "" {
		kill = "default"
	}
	priority, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("priority")))
	if strings.TrimSpace(r.PostFormValue("priority")) == "" {
		priority, err = 0, nil
	}
	switch {
	case kind != "profile" && kind != "group", target == "":
		redirect(w, r, back, "An offer is for a profile or a group; nothing changed.")
		return
	case !clear && mode != "off" && mode != "optional" && mode != "default-on" && mode != "required":
		redirect(w, r, back, "The mode is off, optional, default-on or required; nothing changed.")
		return
	case kill != "default" && kill != "on" && kill != "off", err != nil:
		redirect(w, r, back, "The kill switch is default, on or off, and the priority a number; nothing changed.")
		return
	}
	var list *apiv1.ListExitNodesResponse
	var profiles []*apiv1.Profile
	var groups []*apiv1.Group
	err = s.do(r, func(ctx context.Context) (err error) {
		if list, err = s.b.ExitNodes(ctx); err != nil {
			return err
		}
		if profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		groups, err = s.b.Groups(ctx)
		return err
	})
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	op := &raftv1.SetExitOffer{TargetKind: kind, Clear: clear, KillSwitch: kill,
		BlockLocalNetwork: r.PostFormValue("block") != "", Priority: int32(priority)}
	if !clear {
		op.Mode = mode
	}
	if kind == "profile" {
		for _, p := range profiles {
			if p.GetName() == target {
				op.TargetId = p.GetId()
			}
		}
	} else {
		for _, g := range groups {
			if g.GetName() == target {
				op.TargetId = g.GetId()
			}
		}
	}
	if op.TargetId == "" {
		redirect(w, r, back, "No "+kind+" "+target+"; nothing changed.")
		return
	}
	if !clear {
		for _, n := range fields(r.PostFormValue("exits")) {
			id := ""
			for _, e := range list.GetExitNodes() {
				if e.GetName() == n {
					id = e.GetId()
				}
			}
			if id == "" {
				redirect(w, r, back, "No exit node "+n+"; nothing changed.")
				return
			}
			op.ExitNodeIds = append(op.ExitNodeIds, id)
		}
	}
	title := fmt.Sprintf("The exit node offer of the %s %s: %s", kind, target, mode)
	if clear {
		title = fmt.Sprintf("Remove the exit node offer of the %s %s", kind, target)
	}
	s.change(w, r, back, title, "", admin.Op(op))
}

// hostNames are the names of the devices and the server nodes, sorted as the list (for a datalist).
func hostNames(hosts []*apiv1.Device) []string {
	var out []string
	for _, d := range hosts {
		if d.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED {
			out = append(out, d.GetName())
		}
	}
	return out
}

// hostRef finds a device or a server node by its name: the device ID or the node ID (plan 27).
func hostRef(hosts []*apiv1.Device, name string) (device, node string, ok bool) {
	for _, d := range hosts {
		if d.GetName() != name || d.GetState() == apiv1.DeviceState_DEVICE_STATE_REVOKED {
			continue
		}
		if d.GetServerNode() {
			return "", d.GetId(), true
		}
		return d.GetId(), "", true
	}
	return "", "", false
}

// routePut adds or changes a route (as magrathea admin route put): the same name changes the route; the gateways
// of the form are the complete list.
func (s *Server) routePut(w http.ResponseWriter, r *http.Request) {
	const back = "/routes"
	name := strings.TrimSpace(r.PostFormValue("name"))
	cidrs := fields(r.PostFormValue("cidrs"))
	if name == "" || len(cidrs) == 0 {
		redirect(w, r, back, "A route needs a name and a network; nothing changed.")
		return
	}
	var routes []*apiv1.Route
	var hosts []*apiv1.Device
	err := s.do(r, func(ctx context.Context) (err error) {
		if routes, err = s.b.Routes(ctx); err != nil {
			return err
		}
		hosts, err = s.b.Hosts(ctx)
		return err
	})
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	op := &raftv1.PutRoute{Name: name, Cidrs: cidrs, Routed: r.PostFormValue("routed") != "",
		SiteConnections: r.PostFormValue("site") != ""}
	title := "Add the route " + name
	for _, rt := range routes {
		if rt.GetName() == name {
			op.Id, title = rt.GetId(), "Change the route "+name
		}
	}
	if op.Id == "" {
		if op.Id, err = s.b.NewID(ids.Route); err != nil {
			redirect(w, r, back, err.Error())
			return
		}
	}
	for _, g := range fields(r.PostFormValue("gateways")) {
		host, wt, hasWeight := strings.Cut(g, ":")
		weight := 1
		if hasWeight {
			if weight, err = strconv.Atoi(wt); err != nil || weight < 1 {
				redirect(w, r, back, "Gateway "+host+": the weight is a number from 1; nothing changed.")
				return
			}
		}
		device, node, ok := hostRef(hosts, host)
		if !ok {
			redirect(w, r, back, "No device or server node "+host+"; nothing changed.")
			return
		}
		op.Gateways = append(op.Gateways, &raftv1.RouteGateway{DeviceId: device, NodeId: node, Weight: uint32(weight)})
	}
	s.change(w, r, back, title, "Allow access in the policy: route:"+name+".", admin.Op(op))
}

// routeRemove removes a route.
func (s *Server) routeRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/routes"
	var routes []*apiv1.Route
	if err := s.do(r, func(ctx context.Context) (err error) { routes, err = s.b.Routes(ctx); return err }); err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	for _, rt := range routes {
		if rt.GetId() == r.PathValue("id") {
			s.change(w, r, back, "Remove the route "+rt.GetName(), "A policy line with route:"+rt.GetName()+" must go too.",
				admin.Op(&raftv1.DeleteRoute{Id: rt.GetId()}))
			return
		}
	}
	redirect(w, r, back, "No route "+r.PathValue("id")+".")
}

// dnsAdd adds an admin record of the overlay zone (as magrathea admin dns record add).
func (s *Server) dnsAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/dns"
	name, typ, value := strings.TrimSpace(r.PostFormValue("name")), strings.ToUpper(r.PostFormValue("type")),
		strings.TrimSpace(r.PostFormValue("value"))
	ttl, err := strconv.ParseUint(strings.TrimSpace(r.PostFormValue("ttl")), 10, 32)
	switch {
	case name == "" || value == "":
		redirect(w, r, back, "A record needs a name and a value; nothing changed.")
		return
	case typ != "A" && typ != "AAAA" && typ != "CNAME":
		redirect(w, r, back, "The type is A, AAAA or CNAME; nothing changed.")
		return
	case err != nil:
		redirect(w, r, back, "The TTL is a number of seconds; nothing changed.")
		return
	}
	id, err := s.b.NewID(ids.DNSRecord)
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	s.change(w, r, back, fmt.Sprintf("DNS record %s %s %s", name, typ, value), "",
		admin.Op(&raftv1.PutDNSRecord{Id: id, Name: name, Type: typ, Value: value, TtlS: uint32(ttl)}))
}

// dnsRemove removes an admin record.
func (s *Server) dnsRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/dns"
	var rec *apiv1.DNSRecord
	err := s.do(r, func(ctx context.Context) error {
		_, records, err := s.b.DNSRecords(ctx)
		for _, x := range records {
			if x.GetId() == r.PathValue("id") {
				rec = x
			}
		}
		return err
	})
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	if rec == nil {
		redirect(w, r, back, "No DNS record "+r.PathValue("id")+".")
		return
	}
	s.change(w, r, back, fmt.Sprintf("Remove the DNS record %s %s %s", rec.GetName(), rec.GetType(), rec.GetValue()), "",
		admin.Op(&raftv1.DeleteDNSRecord{Id: rec.GetId()}))
}
