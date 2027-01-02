package gui

// The daily admin pages of release 0.16 (plans/29, question 157): the functions that were only in the CLI. Each form
// builds the operations of the CLI command and shows the review (s.change); the server checks each change again.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/settings"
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
	mux.HandleFunc("GET /profiles", s.listPage("profiles", "Profiles and tokens"))
	mux.HandleFunc("POST /profiles", s.profilePut)
	mux.HandleFunc("POST /tokens", s.tokenCreate)
	mux.HandleFunc("POST /tokens/show", s.tokenShow)
	mux.HandleFunc("GET /settings", s.listPage("settings", "Client settings"))
	mux.HandleFunc("POST /settings", s.settingSet)
}

// fetchNetwork gets the data of the daily admin pages.
func (s *Server) fetchNetwork(ctx context.Context, page string, l *lists) error {
	var err error
	switch page {
	case "dns":
		l.zone, l.dns, err = s.b.DNSRecords(ctx)
	case "routes":
		l.routes, err = s.b.Routes(ctx)
	case "settings":
		if l.settings, err = s.b.Settings(ctx, ""); err != nil {
			return err
		}
		if l.profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		l.groups, err = s.b.Groups(ctx)
	case "profiles":
		if l.profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		if l.groups, err = s.b.Groups(ctx); err != nil {
			return err
		}
		l.users, err = s.b.Users(ctx)
	case "kubernetes":
		if l.k8s, err = s.b.K8sClusters(ctx); err != nil {
			return err
		}
		if l.profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		l.groups, err = s.b.Groups(ctx)
	case "workloads":
		if l.workloads, err = s.b.WorkloadClasses(ctx); err != nil {
			return err
		}
		if l.profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		if l.k8s, err = s.b.K8sClusters(ctx); err != nil {
			return err
		}
	case "gatekeepers":
		if l.gatekeepers, err = s.b.Gatekeepers(ctx); err != nil {
			return err
		}
		if l.profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		l.groups, err = s.b.Groups(ctx)
	case "services":
		if l.services, err = s.b.DeviceServices(ctx, l.removed); err != nil {
			return err
		}
		if l.profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		l.groups, err = s.b.Groups(ctx)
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
			if p, ok := strings.CutPrefix(r.GetName(), "*."); ok {
				row.Cells[0] += " (a wildcard: each name below " + p + " without an own record"
				if n := r.GetWithoutWildcard(); n > 0 {
					row.Cells[0] += fmt.Sprintf("; %d devices with an older agent do not get it", n)
				}
				row.Cells[0] += ")"
			}
			if r.GetHides() != "" {
				row.Cells[0] += " (hides the automatic name " + r.GetHides() + ")"
				row.Class = "warn"
			}
			v.Rows = append(v.Rows, row)
		}
	case "kubernetes":
		k8sRows(l, v)
	case "workloads":
		workloadRows(l, v)
	case "gatekeepers":
		gatekeeperRows(l, v)
	case "services":
		serviceRows(l, v)
	case "exits":
		exitRows(l, v)
	case "profiles":
		profileRows(l, v)
	case "settings":
		settingRows(l, v)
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
		fail(w, r, back, "An exit node needs a name and a device or server node; nothing changed.")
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
		fail(w, r, back, errText(err))
		return
	}
	device, node, ok := hostRef(hosts, host)
	if !ok {
		fail(w, r, back, "No device or server node "+host+"; nothing changed.")
		return
	}
	op := &raftv1.PutExitNode{Name: name, DeviceId: device, NodeId: node}
	verb, title := "Add", "Add the exit node "+name
	for _, e := range list.GetExitNodes() {
		if e.GetName() == name {
			op.Id, verb, title = e.GetId(), "Apply", "Change the exit node "+name
		}
	}
	if op.Id == "" {
		if op.Id, err = s.b.NewID(ids.ExitNode); err != nil {
			fail(w, r, back, errText(err))
			return
		}
	}
	s.change(w, r, back, verb, title, "Allow its use in the policy (exit:"+name+") and offer it to profiles or groups.", admin.Op(op))
}

// exitRemove removes an exit node.
func (s *Server) exitRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/exits"
	var list *apiv1.ListExitNodesResponse
	if err := s.do(r, func(ctx context.Context) (err error) { list, err = s.b.ExitNodes(ctx); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	for _, e := range list.GetExitNodes() {
		if e.GetId() == r.PathValue("id") {
			s.changeFor(w, r, back, e.GetName(), "Remove", "Remove the exit node "+e.GetName(), "", admin.Op(&raftv1.DeleteExitNode{Id: e.GetId()}))
			return
		}
	}
	fail(w, r, back, "No exit node "+r.PathValue("id")+".")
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
	priority, err := atoi32(strings.TrimSpace(r.PostFormValue("priority")))
	if strings.TrimSpace(r.PostFormValue("priority")) == "" {
		priority, err = 0, nil
	}
	switch {
	case kind != "profile" && kind != "group", target == "":
		fail(w, r, back, "An offer is for a profile or a group; nothing changed.")
		return
	case !clear && mode != "off" && mode != "optional" && mode != "default-on" && mode != "required":
		fail(w, r, back, "The mode is off, optional, default-on or required; nothing changed.")
		return
	case kill != "default" && kill != "on" && kill != "off", err != nil:
		fail(w, r, back, "The kill switch is default, on or off, and the priority a number; nothing changed.")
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
		fail(w, r, back, errText(err))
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
		fail(w, r, back, "No "+kind+" "+target+"; nothing changed.")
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
				fail(w, r, back, "No exit node "+n+"; nothing changed.")
				return
			}
			op.ExitNodeIds = append(op.ExitNodeIds, id)
		}
	}
	verb, title := "Apply", fmt.Sprintf("The exit node offer of the %s %s: %s", kind, target, mode)
	if clear {
		verb, title = "Remove", fmt.Sprintf("Remove the exit node offer of the %s %s", kind, target)
	}
	s.change(w, r, back, verb, title, "", admin.Op(op))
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
		fail(w, r, back, "A route needs a name and a network; nothing changed.")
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
		fail(w, r, back, errText(err))
		return
	}
	op := &raftv1.PutRoute{Name: name, Cidrs: cidrs, Routed: r.PostFormValue("routed") != "",
		SiteConnections: r.PostFormValue("site") != ""}
	verb, title := "Add", "Add the route "+name
	for _, rt := range routes {
		if rt.GetName() == name {
			op.Id, verb, title = rt.GetId(), "Apply", "Change the route "+name
		}
	}
	if op.Id == "" {
		if op.Id, err = s.b.NewID(ids.Route); err != nil {
			fail(w, r, back, errText(err))
			return
		}
	}
	for _, g := range fields(r.PostFormValue("gateways")) {
		host, wt, hasWeight := strings.Cut(g, ":")
		weight := 1
		if hasWeight {
			if weight, err = strconv.Atoi(wt); err != nil || weight < 1 {
				fail(w, r, back, "Gateway "+host+": the weight is a number from 1; nothing changed.")
				return
			}
		}
		device, node, ok := hostRef(hosts, host)
		if !ok {
			fail(w, r, back, "No device or server node "+host+"; nothing changed.")
			return
		}
		op.Gateways = append(op.Gateways, &raftv1.RouteGateway{DeviceId: device, NodeId: node, Weight: uint32(weight)})
	}
	s.change(w, r, back, verb, title, "Allow access in the policy: route:"+name+".", admin.Op(op))
}

// routeRemove removes a route.
func (s *Server) routeRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/routes"
	var routes []*apiv1.Route
	if err := s.do(r, func(ctx context.Context) (err error) { routes, err = s.b.Routes(ctx); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	for _, rt := range routes {
		if rt.GetId() == r.PathValue("id") {
			s.changeFor(w, r, back, rt.GetName(), "Remove", "Remove the route "+rt.GetName(), "Then remove the lines with route:"+rt.GetName()+" from the policy (the page Policy).",
				admin.Op(&raftv1.DeleteRoute{Id: rt.GetId()}))
			return
		}
	}
	fail(w, r, back, "No route "+r.PathValue("id")+".")
}

// dnsAdd adds an admin record of the overlay zone (as magrathea admin dns record add).
func (s *Server) dnsAdd(w http.ResponseWriter, r *http.Request) {
	const back = "/dns"
	name, typ, value := strings.TrimSpace(r.PostFormValue("name")), strings.ToUpper(r.PostFormValue("type")),
		strings.TrimSpace(r.PostFormValue("value"))
	ttl, err := strconv.ParseUint(strings.TrimSpace(r.PostFormValue("ttl")), 10, 32)
	switch {
	case name == "" || value == "":
		fail(w, r, back, "A record needs a name and a value; nothing changed.")
		return
	case typ != "A" && typ != "AAAA" && typ != "CNAME":
		fail(w, r, back, "The type is A, AAAA or CNAME; nothing changed.")
		return
	case err != nil:
		fail(w, r, back, "The TTL is a number of seconds; nothing changed.")
		return
	}
	id, err := s.b.NewID(ids.DNSRecord)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	s.change(w, r, back, "Add", fmt.Sprintf("Add the DNS record %s %s %s (TTL %d s)", name, typ, value, ttl), "",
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
		fail(w, r, back, errText(err))
		return
	}
	if rec == nil {
		fail(w, r, back, "No DNS record "+r.PathValue("id")+".")
		return
	}
	s.change(w, r, back, "Remove", fmt.Sprintf("Remove the DNS record %s %s %s", rec.GetName(), rec.GetType(), rec.GetValue()), "",
		admin.Op(&raftv1.DeleteDNSRecord{Id: rec.GetId()}))
}

// profileRows are the profiles (the join tokens are not listed: only made).
func profileRows(l *lists, v *listView) {
	v.Columns, v.Empty = []string{"Profile", "Outage budget", "Bootstrap lifetime", "Mode", "Groups"}, "No profiles."
	v.Intro = "A profile is the template of devices without a user (servers): their outage budget, mode and groups. " +
		"A join token is for one or more new devices of a profile or a user. The page does not list the join tokens " +
		"(the server nodes keep only their hashes): make one below, or show one whose value is on this device."
	v.Hosts = hostNames(l.devices)
	for _, g := range l.groups {
		v.Groups = append(v.Groups, g.GetName())
	}
	for _, p := range l.profiles {
		v.Profiles = append(v.Profiles, p.GetName())
		v.Rows = append(v.Rows, listRow{ID: p.GetId(), Cells: []string{p.GetName(), durText(p.GetOutageBudgetMs()),
			durText(p.GetBootstrapLifetimeMs()), p.GetApprovalMode(), dash(strings.Join(p.GetGroups(), ", "))},
			Details: details(p), Kind: "profile",
			Fields: map[string]string{"name": p.GetName(), "budget": duration(p.GetOutageBudgetMs()),
				"boot": duration(p.GetBootstrapLifetimeMs()), "mode": p.GetApprovalMode(), "groups": strings.Join(p.GetGroups(), ","),
				"rotation": map[bool]string{true: duration(p.GetKeyRotationMs()), false: ""}[p.GetKeyRotationMs() > 0],
				"ownidle":  limitField(p.GetIdleMs()), "ownconfirm": limitField(p.GetConfirmMs())},
			Checks: map[string]bool{"strict": p.GetStrictOutbound(), "debug": p.GetDebugPermitted()}})
	}
	for _, u := range l.users {
		v.Users = append(v.Users, u.GetLogin())
	}
}

// duration shows milliseconds as the value of a duration field: days when they are whole, else Go without the zero
// units (S-94: "1h30m0s" is "1h30m", "2h0m0s" is "2h"). A text for a person uses durText.
func duration(ms int64) string {
	d := time.Duration(ms) * time.Millisecond
	if d > 0 && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return admin.DurationInput(d)
}

// durText shows milliseconds as a duration for a person ("27 h", "2 days 3 h"; admin.DurationText).
func durText(ms int64) string { return admin.DurationText(time.Duration(ms) * time.Millisecond) }

// parseDuration reads a duration of a form: Go (24h, 90m), days (30d, 1d12h) or the display format ("2 days 3 h";
// admin.ParseDuration). Empty: def.
func parseDuration(s string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(s) == "" {
		return def, nil
	}
	d, err := admin.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("duration %q", strings.TrimSpace(s))
	}
	return d, nil
}

// profilePut adds or changes a profile (as magrathea admin profile put: the fields of the form are all fields).
func (s *Server) profilePut(w http.ResponseWriter, r *http.Request) {
	const back = "/profiles"
	name, mode := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("mode")
	budget, err1 := parseDuration(r.PostFormValue("budget"), 24*time.Hour)
	boot, err2 := parseDuration(r.PostFormValue("boot"), 90*24*time.Hour)
	rotation, err3 := parseDuration(r.PostFormValue("rotation"), 0)
	switch {
	case name == "":
		fail(w, r, back, "A profile needs a name; nothing changed.")
		return
	case err1 != nil || err2 != nil || err3 != nil:
		fail(w, r, back, "The durations are for example 24h, 90m or 30d; nothing changed.")
		return
	case mode != "auto" && mode != "auto-restricted" && mode != "holding" && mode != "approval":
		fail(w, r, back, "The mode is auto, auto-restricted, holding or approval; nothing changed.")
		return
	}
	var profiles []*apiv1.Profile
	var groups []*apiv1.Group
	err := s.do(r, func(ctx context.Context) (err error) {
		if profiles, err = s.b.Profiles(ctx); err != nil {
			return err
		}
		groups, err = s.b.Groups(ctx)
		return err
	})
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	op := &raftv1.PutProfile{Name: name, OutageBudgetMs: budget.Milliseconds(), BootstrapLifetimeMs: boot.Milliseconds(),
		ApprovalMode: mode, StrictOutbound: r.PostFormValue("strict") != "", KeyRotationMs: rotation.Milliseconds(),
		DebugPermitted: r.PostFormValue("debug") != ""}
	verb, title := "Add", "Add the profile "+name
	for _, p := range profiles {
		if p.GetName() == name {
			op.Id, verb, title = p.GetId(), "Apply", "Change the profile "+name
		}
	}
	if op.Id == "" {
		if op.Id, err = s.b.NewID(ids.Profile); err != nil {
			fail(w, r, back, errText(err))
			return
		}
	}
	for _, n := range fields(r.PostFormValue("groups")) {
		id := ""
		for _, g := range groups {
			if g.GetName() == n {
				id = g.GetId()
			}
		}
		if id == "" {
			fail(w, r, back, "No group "+n+"; nothing changed.")
			return
		}
		op.GroupIds = append(op.GroupIds, id)
	}
	s.change(w, r, back, verb, title, "", admin.Op(op))
}

// tokenCreate makes a join token (as magrathea admin token create, with all its options): the review, then the join
// text as a QR code, a file and MGJ1 text. The value stays on this device; for a proposal, the Changes page shows
// the join text after the approval.
func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	const back = "/profiles"
	kind, target := r.PostFormValue("kind"), strings.TrimSpace(r.PostFormValue("target"))
	mode, ip4, replace := r.PostFormValue("mode"), strings.TrimSpace(r.PostFormValue("ip4")), strings.TrimSpace(r.PostFormValue("replace"))
	valid, err := parseDuration(r.PostFormValue("valid"), 24*time.Hour)
	uses := 1
	if u := strings.TrimSpace(r.PostFormValue("uses")); u != "" {
		if uses, err = atoi32(u); err != nil || uses < 0 {
			fail(w, r, back, "The number of uses is 0 (no limit) or more; nothing changed.")
			return
		}
	}
	switch {
	case err != nil || valid <= 0:
		fail(w, r, back, "The validity is for example 24h or 7d; nothing changed.")
		return
	case mode != "auto" && mode != "auto-restricted" && mode != "holding" && mode != "approval":
		fail(w, r, back, "The mode is auto, auto-restricted, holding or approval; nothing changed.")
		return
	case replace == "" && kind != "profile" && kind != "user", replace == "" && target == "":
		fail(w, r, back, "A token is for a profile or a user (or it replaces a device); nothing changed.")
		return
	case replace != "" && (ip4 != "" || uses != 1):
		fail(w, r, back, "A token that replaces a device is single-use, with the address of that device; nothing changed.")
		return
	}
	tok := &raftv1.CreateToken{ApprovalMode: mode, MaxUses: uint32(uses), Ip4: ip4}
	var ops []*raftv1.Operation
	title := ""
	err = s.do(r, func(ctx context.Context) error {
		switch {
		case replace != "":
			old, err := s.b.ReplacedDevice(ctx, replace)
			if err != nil {
				return err
			}
			tok.ReplacesDeviceId = old.GetId()
			title = "A join token for the device that replaces " + old.GetName()
			if old.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED {
				ops = append(ops, admin.Op(&raftv1.SetDeviceState{DeviceId: old.GetId(), State: "revoked"}))
				title += " (it is revoked in the same change set)"
			}
		case kind == "profile":
			profiles, err := s.b.Profiles(ctx)
			if err != nil {
				return err
			}
			for _, p := range profiles {
				if p.GetName() == target {
					tok.Kind, tok.ProfileId = "profile", p.GetId()
				}
			}
			if tok.ProfileId == "" {
				return fmt.Errorf("no profile %s", target)
			}
			title = "A join token for the profile " + target
		default:
			users, err := s.b.Users(ctx)
			if err != nil {
				return err
			}
			for _, u := range users {
				if u.GetLogin() == target {
					tok.Kind, tok.UserId = "user", u.GetId()
				}
			}
			if tok.UserId == "" {
				return fmt.Errorf("no user %s", target)
			}
			title = "A join token for a device of " + target
		}
		return nil
	})
	if err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	value, err := s.b.NewJoinToken(tok, valid)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	ops = append(ops, admin.Op(tok))
	title += fmt.Sprintf(", %s, valid %s", plural(uses, "use", "uses"), durText(valid.Milliseconds()))
	if uses == 0 {
		title = strings.Replace(title, "0 uses", "no limit of uses", 1)
	}
	if ip4 != "" {
		title += ", address " + ip4
	}
	s.changeJoin(w, r, back, title, mode, value, ops...)
}

// changeJoin is change for a change set with a join token: after the apply, the result has the join text.
func (s *Server) changeJoin(w http.ResponseWriter, r *http.Request, back, title, mode, value string, ops ...*raftv1.Operation) {
	var effects *apiv1.Effects
	var p Pending
	var who *apiv1.WhoAmIResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		effects, p, err = s.b.Prepare(ctx, ops...)
		return err
	})
	if err != nil {
		admin.ForgetTokens(err, ops...) // S-642: the value of a token that is not submitted does not stay
		fail(w, r, back, title+": "+errText(err))
		return
	}
	rv := s.changeReview(&review{title: title, verb: "Create", back: back, effects: effects}, title, p, who)
	run := rv.run
	rv.run = func(ctx context.Context) (result, error) {
		res, err := run(ctx)
		if err != nil {
			admin.ForgetTokens(err, ops...)
			return res, err
		}
		if strings.Contains(res.notice, "proposed as") {
			return res, nil // a proposal: the Changes page shows the join text after the approval
		}
		text, waits, err := s.b.JoinDescriptorWait(ctx, value)
		if err != nil {
			return res, err
		}
		res.joinText, res.mode = text, mode
		res.joinNote = title + ". " + map[string]string{"auto": "A new device is active at once.",
			"auto-restricted": "A new device is active at once, but restricted (only the API and the overlay DNS, and " +
				"the rules for group:mg:new-device) until an approver promotes it.",
			"holding":  "A new device waits in the state quarantined until an admin approves it.",
			"approval": "A new device waits until an admin approves it.",
			"workload": workloadJoinNote}[mode]
		res.notice = ""
		if waits != "" {
			res.notice = "The address is in the IP pool lease of the server node " + waits + ": the node gives it back " +
				"some seconds later; a join before that is refused, try again."
		}
		return res, nil
	}
	id := s.addReview(r, rv)
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// settingKey is a client setting of the catalogue for the forms; Choices: its fixed set of values (the check of the
// server), empty for a free value.
type settingKey struct {
	Key, Doc string
	Choices  []string
}

// settingChoices are the fixed values of a client setting, from the catalogue that checks them (GUI review 0.54, R4
// M9); nil for a free value.
func settingChoices(key string) []string {
	if d := settings.Lookup(key); d != nil {
		return d.Choices
	}
	return nil
}

// settingText shows the JSON value of a setting as the text of a form: a list separated by commas, a string without
// its quotes.
func settingText(raw string) string {
	if strings.HasPrefix(raw, "[") {
		return strings.Join(settings.Strings(raw), ",")
	}
	return settings.String(raw)
}

// settingRows are the entries of the layers (as magrathea admin setting list), and the effective settings of a
// device when the page has ?device=<name>.
func settingRows(l *lists, v *listView) {
	v.Columns, v.Empty = []string{"Layer", "Setting", "Value", "Rule"}, "No settings in the layers: the defaults apply."
	v.Intro = "A value goes from the network to the profile, the groups (the highest priority wins) and the device; " +
		"the rule says what the user can override (simple, advanced or locked)."
	v.Hosts, v.Device = hostNames(l.devices), l.device
	for _, p := range l.profiles {
		v.Profiles = append(v.Profiles, p.GetName())
	}
	for _, g := range l.groups {
		v.Groups = append(v.Groups, g.GetName())
	}
	for _, d := range settings.Catalogue {
		v.Keys = append(v.Keys, settingKey{Key: d.Key, Doc: d.Doc, Choices: d.Choices})
	}
	for _, e := range l.settings.GetEntries() {
		layer := e.GetLayer()
		if e.GetTargetName() != "" {
			layer += " " + e.GetTargetName()
		}
		if e.GetPriority() != 0 {
			layer += fmt.Sprintf(" (priority %d)", e.GetPriority())
		}
		v.Rows = append(v.Rows, listRow{ID: e.GetLayer() + "-" + e.GetTargetId() + "-" + e.GetKey(),
			Cells: []string{layer, e.GetKey(), dash(settingText(e.GetValue())), or(e.GetRule(), "none")}, Details: details(e),
			Kind: "setting", Fields: map[string]string{"layer": e.GetLayer(), "target": e.GetTargetName(), "key": e.GetKey(),
				"value": settingText(e.GetValue()), "rule": e.GetRule(), "priority": fmt.Sprint(e.GetPriority())}})
	}
	if l.device != "" && l.settings != nil {
		for _, e := range l.settings.GetEffective() {
			v.Effective = append(v.Effective, fmt.Sprintf("%s: %s (rule %s; from %s)", e.GetKey(), settingText(e.GetValue()),
				e.GetRule(), e.GetSource()))
		}
		for _, c := range l.settings.GetConflicts() {
			v.Effective = append(v.Effective, "Conflict: "+c)
		}
	}
}

// settingSet sets or clears a client setting in one layer (as magrathea admin setting set|clear): an empty value
// and no rule removes the entry.
func (s *Server) settingSet(w http.ResponseWriter, r *http.Request) {
	const back = "/settings"
	layer, target, key := r.PostFormValue("layer"), strings.TrimSpace(r.PostFormValue("target")), r.PostFormValue("key")
	rule, text := r.PostFormValue("rule"), strings.TrimSpace(r.PostFormValue("value"))
	clear := r.PostFormValue("clear") != ""
	def := settings.Lookup(key)
	priority := 0
	var err error
	if p := strings.TrimSpace(r.PostFormValue("priority")); p != "" {
		priority, err = atoi32(p)
	}
	switch {
	case def == nil:
		fail(w, r, back, "No setting "+key+"; nothing changed.")
		return
	case layer != settings.LayerNetwork && layer != settings.LayerProfile && layer != settings.LayerGroup &&
		layer != settings.LayerDevice, layer != settings.LayerNetwork && target == "":
		fail(w, r, back, "A setting is for the network, a profile, a group or a device; nothing changed.")
		return
	case rule != "" && rule != "simple" && rule != "advanced" && rule != "locked", err != nil:
		fail(w, r, back, "The rule is simple, advanced or locked, and the priority a number; nothing changed.")
		return
	case !clear && text == "" && rule == "":
		fail(w, r, back, "A value or a rule is necessary (to remove the entry: Remove); nothing changed.")
		return
	}
	op := &raftv1.SetSetting{Layer: layer, Key: key, Priority: int32(priority)}
	if !clear {
		op.Rule = rule
		if text != "" {
			op.Value = def.Parse(text)
		}
	}
	err = s.do(r, func(ctx context.Context) error {
		switch layer {
		case settings.LayerProfile:
			ps, err := s.b.Profiles(ctx)
			for _, p := range ps {
				if p.GetName() == target {
					op.TargetId = p.GetId()
				}
			}
			return err
		case settings.LayerGroup:
			gs, err := s.b.Groups(ctx)
			for _, g := range gs {
				if g.GetName() == target {
					op.TargetId = g.GetId()
				}
			}
			return err
		case settings.LayerDevice:
			hs, err := s.b.Hosts(ctx)
			if d, _, ok := hostRef(hs, target); ok {
				op.TargetId = d
			}
			return err
		}
		return nil
	})
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	if layer != settings.LayerNetwork && op.TargetId == "" {
		fail(w, r, back, "No "+layer+" "+target+"; nothing changed.")
		return
	}
	where := layer
	if target != "" && layer != settings.LayerNetwork {
		where += " " + target
	}
	verb, title := "Apply", fmt.Sprintf("Setting %s of the %s: %s", key, where, dash(text))
	if rule != "" && !clear {
		title += ", rule " + rule
	}
	if clear {
		verb, title = "Remove", fmt.Sprintf("Remove the setting %s of the %s", key, where)
	}
	s.change(w, r, back, verb, title, "", admin.Op(op))
}

// atoi32 parses a decimal number that fits into an int32 (S-21: no wrap in a conversion to int32 or uint32).
func atoi32(s string) (int, error) {
	n, err := strconv.ParseInt(s, 10, 32)
	return int(n), err
}

// tokenShow shows the join text of a token whose value is on this device (as admin token show): for example the
// token of an MCP proposal that another admin approved. The value is a secret: the page is the result page.
func (s *Server) tokenShow(w http.ResponseWriter, r *http.Request) {
	const back = "/profiles"
	id := strings.TrimSpace(r.PostFormValue("token"))
	if id == "" {
		fail(w, r, back, "Show a token: the ID of the token; nothing shown.")
		return
	}
	var text string
	if err := s.do(r, func(ctx context.Context) (err error) { text, err = s.b.JoinTextFor(ctx, id); return err }); err != nil {
		fail(w, r, back, "Show the token "+id+": "+errText(err))
		return
	}
	res := result{notice: "The join token " + id + " (its value is on this device).", joinText: text}
	rid := s.addReview(r, &review{title: "The join token " + id, back: back, done: &res})
	http.Redirect(w, r, "/review/"+rid, http.StatusSeeOther)
}
