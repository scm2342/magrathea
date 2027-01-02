package gui

// The page Services (plan 61 §4 and §10, ADR-0093): the gate device_services, the offers of the profiles and the
// groups, the services of the devices and their identities (as magrathea admin service). Each form builds the
// operation of the CLI (internal/admin) and shows the review.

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
)

const servicesBack = "/services"

func (s *Server) serviceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /services", s.listPage("services", "Services"))
	mux.HandleFunc("POST /services", s.servicePut)
	mux.HandleFunc("POST /services/gate", s.serviceGate)
	mux.HandleFunc("POST /services/offers", s.serviceOffer)
	mux.HandleFunc("POST /services/{id}/{action}", s.serviceAction)
}

// serviceRows makes the rows of the page Services: the gate, each offer, then each service with its identities.
func serviceRows(l *lists, v *listView) {
	v.Columns, v.Empty = []string{"Name", "Kind", "Details", "State"}, "No services."
	v.Hosts = hostNames(l.devices)
	for _, p := range l.profiles {
		v.Profiles = append(v.Profiles, p.GetName())
	}
	for _, g := range l.groups {
		v.Groups = append(v.Groups, g.GetName())
	}
	mode := l.services.GetMode()
	if mode == "" {
		mode = "off"
	}
	v.Rows = append(v.Rows, listRow{ID: "gate", Kind: "servicegate", Cells: []string{"device_services", "gate",
		"off: no service runs; profiles: only the offers of profiles; all: also the offers of groups", mode},
		Fields: map[string]string{"mode": mode}})
	for _, o := range l.services.GetOffers() {
		desc := fmt.Sprintf("groups %s, at most %d services, approval %s", dash(strings.Join(o.GetGroups(), ", ")),
			o.GetMax(), o.GetApproval())
		lifetime := ""
		if o.GetLifetimeMs() > 0 {
			lifetime = duration(o.GetLifetimeMs())
			desc += ", lifetime " + durText(o.GetLifetimeMs())
		}
		if len(o.GetZoneNames()) > 0 {
			desc += ", zone names " + strings.Join(o.GetZoneNames(), ", ")
		}
		if o.GetOwn() {
			desc += ", own (the other devices of the same user)"
		}
		if o.GetIdentity() {
			desc += ", identity of the caller"
		}
		if o.GetIdentityStrict() {
			desc += ", " + admin.StrictText
		}
		v.Rows = append(v.Rows, listRow{ID: o.GetTargetKind() + "-" + o.GetTargetId(), Kind: "serviceoffer",
			Cells: []string{o.GetTargetName(), "offer of the " + o.GetTargetKind(), desc, "-"}, Details: details(o),
			Fields: map[string]string{"kind": o.GetTargetKind(), "target": o.GetTargetName(),
				"groups": strings.Join(o.GetGroups(), ","), "max": strconv.FormatUint(uint64(o.GetMax()), 10),
				"lifetime": lifetime, "approval": o.GetApproval(), "zone": strings.Join(o.GetZoneNames(), ",")},
			Checks: map[string]bool{"own": o.GetOwn(), "identity": o.GetIdentity(),
				"identitystrict": o.GetIdentityStrict()}})
	}
	for _, sv := range l.services.GetServices() {
		var ports, hosts []string
		for _, p := range sv.GetPorts() {
			ports = append(ports, strconv.FormatUint(uint64(p), 10))
		}
		for _, i := range sv.GetIdentities() {
			hosts = append(hosts, i.GetHostName())
		}
		desc := "ports " + strings.Join(ports, ", ") + "; groups " + dash(strings.Join(sv.GetGroups(), ", "))
		if len(sv.GetZoneNames()) > 0 {
			desc += "; zone names " + strings.Join(sv.GetZoneNames(), ", ")
		}
		if sv.GetOwn() {
			desc += "; own (the other devices of its user)"
		}
		if sv.GetIdentity() {
			desc += "; identity of the caller"
		}
		if sv.GetIdentityStrict() {
			desc += "; " + admin.StrictText
		}
		if ms := sv.GetEndMs(); ms > 0 && sv.GetState() == "stopped" {
			desc += "; stopped " + time.UnixMilli(ms).Local().Format(time.DateTime)
		} else if ms > 0 {
			desc += "; end " + time.UnixMilli(ms).Local().Format(time.DateTime)
		}
		state := admin.ServiceState(sv)
		row := listRow{ID: sv.GetId(), Kind: "service", State: sv.GetState(), Value: sv.GetName(),
			Cells: []string{sv.GetName(), "service (" + sv.GetSource() + ")", desc, state}, Details: details(sv),
			Waiting: sv.GetState() == "pending",
			Fields: map[string]string{"name": sv.GetName(), "hosts": strings.Join(hosts, ","),
				"ports": strings.Join(ports, ","), "groups": strings.Join(sv.GetGroups(), ","),
				"zone": strings.Join(sv.GetZoneNames(), ",")},
			Checks: map[string]bool{"admin": sv.GetSource() == "admin", "identity": sv.GetIdentity(),
				"identitystrict": sv.GetIdentityStrict()}}
		if row.Waiting || strings.HasPrefix(state, "active,") {
			row.Class = "warn"
		}
		v.Rows = append(v.Rows, row)
		for _, i := range sv.GetIdentities() {
			st := "active"
			switch {
			case !i.GetCapable():
				st = "stopped, the host does not report device/service-proxy"
			case !i.GetKey():
				st = "pending, waits for the key of the host"
			case !i.GetRuns():
				st = "stopped, not in the overlay (host " + i.GetHostState() + ")"
			case !admin.IdentityRuns(i): // S-430: the proxy that the host reports
				word := map[string]string{"fails": "failed", "stopped": "stopped", "starts": "pending",
					"unknown": "offline"}[i.GetProxyState()]
				st = word + ", the proxy " + admin.RunStateText(i.GetProxyState(), i.GetProxyReason(),
					i.GetProxyReportedMs())
			}
			var notes []string
			if i.GetSigningKey() {
				notes = append(notes, admin.SigningKeyText)
			}
			if id := admin.IdentityText(admin.IdentityKindService, admin.ServiceIdentityStatus(i)); id != "" &&
				id != "off" {
				notes = append(notes, "the identity of the caller "+id) // plan 74 step f
			}
			for _, n := range notes {
				st = withStateNote(st, n)
			}
			addr := dash(i.GetIp4())
			if i.GetIp6() != "" {
				addr += ", " + i.GetIp6()
			}
			v.Rows = append(v.Rows, listRow{ID: i.GetId(), Cells: []string{i.GetName(), "identity of " + sv.GetName(),
				addr + " on " + i.GetHostName(), st}, Details: details(i)})
		}
	}
}

// serviceGate sets the gate device_services (as magrathea admin service gate).
func (s *Server) serviceGate(w http.ResponseWriter, r *http.Request) {
	mode := strings.TrimSpace(r.PostFormValue("mode"))
	if mode != "off" && mode != "profiles" && mode != "all" {
		fail(w, r, servicesBack, "The gate is off, profiles or all; nothing changed.")
		return
	}
	note := "On (profiles or all) is critical: the devices of the offers can publish services."
	if mode == "off" {
		note = "Off: all services of devices stop until the gate is on again."
	}
	s.change(w, r, servicesBack, "Apply", "Set the gate of the services of devices to "+mode, note,
		admin.Op(&raftv1.SetDeviceServices{Mode: mode}))
}

// withStateNote adds a note to the state of a list: after ", " when the state has no note yet, else after "; ". The web GUI
// shows the part of a state before the first comma as its badge (stateWord), and the rest as its note.
func withStateNote(state, note string) string {
	if strings.Contains(state, ",") {
		return state + "; " + note
	}
	return state + ", " + note
}

// serviceLookup gets the lists that the operations of the services need.
func (s *Server) serviceLookup(ctx context.Context) (admin.ServiceLookup, error) {
	l := admin.ServiceLookup{NewID: s.b.NewID}
	var err error
	if l.Hosts, err = s.b.Hosts(ctx); err != nil {
		return l, err
	}
	if l.Groups, err = s.b.Groups(ctx); err != nil {
		return l, err
	}
	l.Profiles, err = s.b.Profiles(ctx)
	return l, err
}

// parsePorts reads a list of TCP ports, separated by commas or spaces.
func parsePorts(v string) ([]uint32, error) {
	var out []uint32
	for _, p := range fields(v) {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("the port %q is not a TCP port", p)
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

// servicePut adds or changes a service of an admin (as magrathea admin service put).
func (s *Server) servicePut(w http.ResponseWriter, r *http.Request) {
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	ports, err := parsePorts(f("ports"))
	if err != nil {
		fail(w, r, servicesBack, "A service needs TCP ports from 1 to 65535: "+err.Error()+"; nothing changed.")
		return
	}
	// The form has the current value of the option identity (plan 64 §7).
	identity, strict := r.PostFormValue("identity") != "", r.PostFormValue("identitystrict") != "" // plan 77 step f
	spec := admin.ServiceSpec{Name: f("name"), Hosts: fields(f("hosts")), Ports: ports, Groups: fields(f("groups")),
		ZoneNames: fields(f("zone")), Identity: &identity, IdentityStrict: &strict}
	var op *raftv1.PutService
	verb, title := "Add", "Add the service "+spec.Name
	err = s.do(r, func(ctx context.Context) error {
		v, err := s.b.DeviceServices(ctx, false)
		if err != nil {
			return err
		}
		for _, sv := range v.GetServices() {
			if sv.GetSource() == "admin" && sv.GetName() == spec.Name && sv.GetState() != "removed" {
				verb, title = "Apply", "Change the service "+spec.Name
			}
		}
		l, err := s.serviceLookup(ctx)
		if err != nil {
			return err
		}
		op, err = admin.PutServiceOp(v, l, spec)
		return err
	})
	if err != nil {
		fail(w, r, servicesBack, errText(err)+"; nothing changed.")
		return
	}
	s.change(w, r, servicesBack, verb, title, "The service does not operate until root on each host sets the backend "+
		"(magrathea services backend).", admin.Op(op))
}

// serviceAction removes or approves a service (as magrathea admin service remove|approve).
func (s *Server) serviceAction(w http.ResponseWriter, r *http.Request) {
	id, action := r.PathValue("id"), r.PathValue("action")
	if action != "remove" && action != "approve" {
		http.NotFound(w, r)
		return
	}
	var sv *apiv1.DeviceServiceInfo
	var op *raftv1.Operation
	err := s.do(r, func(ctx context.Context) error {
		v, err := s.b.DeviceServices(ctx, false)
		if err != nil {
			return err
		}
		if sv, err = admin.ServiceByRef(v, id); err != nil {
			return err
		}
		if action == "remove" {
			op = admin.Op(&raftv1.RemoveService{Id: sv.GetId()})
			return nil
		}
		a, err := admin.ApproveServiceOp(sv)
		op = admin.Op(a)
		return err
	})
	if err != nil {
		fail(w, r, servicesBack, errText(err)+"; nothing changed.")
		return
	}
	if action == "remove" {
		s.change(w, r, servicesBack, "Remove", "Remove the service "+sv.GetName(), "It revokes the identities of the service "+
			"on its hosts.", op)
		return
	}
	s.change(w, r, servicesBack, "Approve", "Approve the service "+sv.GetName(), "The service gets its identities with the "+
		"ports, the groups and the names of the review.", op)
}

// serviceOffer sets or clears the offer of a profile or a group (as magrathea admin service offer).
func (s *Server) serviceOffer(w http.ResponseWriter, r *http.Request) {
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	kind, target, clear := f("kind"), f("target"), r.PostFormValue("clear") != ""
	if (kind != "profile" && kind != "group") || target == "" {
		fail(w, r, servicesBack, "An offer is for a profile or a group; nothing changed.")
		return
	}
	// The form has the current values of each field; an empty maximum keeps the current one, or gives the default of
	// a new offer (S-454: 5 for a profile, 3 for a group).
	spec := admin.ServiceOfferSpec{Clear: clear, Groups: fields(f("groups")), Own: r.PostFormValue("own") != "",
		Approval: or(f("approval"), "admin"), ZoneNames: fields(f("zone")),
		Identity: r.PostFormValue("identity") != "", IdentityStrict: r.PostFormValue("identitystrict") != "",
		Given: map[string]bool{admin.OfferGroups: true, admin.OfferOwn: true, admin.OfferLifetime: true,
			admin.OfferApproval: true, admin.OfferZone: true, admin.OfferMax: f("max") != "", admin.OfferIdentity: true,
			admin.OfferIdentityStrict: true}}
	if kind == "profile" {
		spec.Profile = target
	} else {
		spec.Group = target
	}
	if !clear {
		if m := f("max"); m != "" {
			n, err := strconv.ParseUint(m, 10, 32)
			if err != nil {
				fail(w, r, servicesBack, "The maximum number of services is a number; nothing changed.")
				return
			}
			spec.Max = uint32(n)
		}
		d, err := parseDuration(f("lifetime"), 0)
		if err != nil {
			fail(w, r, servicesBack, "The lifetime is a duration such as 8h or 30d (0: no end); nothing changed.")
			return
		}
		spec.Lifetime = d
	}
	var op *raftv1.PutServiceOffer
	err := s.do(r, func(ctx context.Context) error {
		l, err := s.serviceLookup(ctx)
		if err != nil {
			return err
		}
		v, err := s.b.DeviceServices(ctx, false)
		if err != nil {
			return err
		}
		l.Offers = v.GetOffers()
		op, err = admin.ServiceOfferOp(l, spec)
		return err
	})
	if err != nil {
		fail(w, r, servicesBack, errText(err)+"; nothing changed.")
		return
	}
	verb, title, note := "Apply", "Set the service offer of the "+kind+" "+target, "Critical: its devices can publish services "+
		"(a host without a person)."
	if spec.Approval == "none" {
		note += " Approval none: a new service is active at once, without an approver."
	}
	if clear {
		verb, title, note = "Remove", "Remove the service offer of the "+kind+" "+target, "The services of the offer stop."
	}
	s.change(w, r, servicesBack, verb, title, note, admin.Op(op))
}
