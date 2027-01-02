package gui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// auditSpan is the default time span of the audit page (as the TUI and audit list -since).
const auditSpan = 24 * time.Hour

// adminTabs are the pages for the roles that can read the network (plans/20).
// The navigation shows them in groups (design option B): the order in a group is the order of this list.
var adminTabs = []tabLink{
	{Name: "Dashboard", Path: "/dashboard", Group: "Network"},
	{Name: "Devices", Path: "/devices", Group: "Network"}, {Name: "Topology", Path: "/topology", Group: "Network"},
	{Name: "Policy", Path: "/policy", Group: "Network"}, {Name: "DNS", Path: "/dns", Group: "Network"},
	{Name: "Routes", Path: "/routes", Group: "Network"}, {Name: "Exit nodes", Path: "/exits", Group: "Network"},
	{Name: "Kubernetes", Path: "/kubernetes", Group: "Network"}, // release 0.47 (plan 56)
	{Name: "Services", Path: "/services", Group: "Network"},     // plan 61 (the services of devices)
	{Name: "Workloads", Path: "/workloads", Group: "Network"},   // release 0.58 (plan 73 §12)
	{Name: "Users", Path: "/users", Group: "People"}, {Name: "Groups", Path: "/groups", Group: "People"},
	{Name: "Profiles and tokens", Path: "/profiles", Group: "People"},
	{Name: "Invitations", Path: "/invitations", Group: "People"}, // release 0.31 (plan 40 §3.5)
	{Name: "Changes", Path: "/changes", Group: "Security"}, {Name: "Certificates", Path: "/certificates", Group: "Security"},
	{Name: "Audit", Path: "/audit", Group: "Security"},
	{Name: "Gatekeepers", Path: "/gatekeepers", Group: "Security"}, // release 0.60 (plan 79)
	{Name: "Client settings", Path: "/settings", Group: "Advanced"},
	{Name: "Configuration", Path: "/config", Group: "Advanced"}, // release 0.40 (plan 43 §9)
	{Name: "Advanced", Path: "/advanced", Group: "Advanced"},
}

func (s *Server) adminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /devices", s.listPage("devices", "Devices"))
	mux.HandleFunc("GET /users", s.listPage("users", "Users"))
	mux.HandleFunc("GET /groups", s.listPage("groups", "Groups"))
	mux.HandleFunc("GET /certificates", s.listPage("certificates", "Certificates"))
	mux.HandleFunc("GET /audit", s.listPage("audit", "Audit"))
	mux.HandleFunc("GET /invitations", s.invitationsPage)
	mux.HandleFunc("POST /invitations", s.invitationMake)
	mux.HandleFunc("POST /devices/{id}/{action}", s.deviceAction)
	mux.HandleFunc("POST /users", s.userCreate)
	mux.HandleFunc("POST /users/{id}/{action}", s.userAction)
	mux.HandleFunc("POST /groups/{id}/users", s.groupUsers)
	mux.HandleFunc("POST /groups", s.groupCreate)
	mux.HandleFunc("POST /audit/retention", s.auditRetention)
	s.changeRoutes(mux)
	s.networkRoutes(mux)
	s.k8sRoutes(mux)
	s.workloadRoutes(mux)
	s.gatekeeperRoutes(mux)
	s.serviceRoutes(mux)
	s.advancedRoutes(mux)
	s.oidcRoutes(mux)
	s.configRoutes(mux)
}

// lists is the data of the admin pages: the devices and the proposals always (for the badge), the rest for the
// page.
type lists struct {
	devices     []*apiv1.Device
	changes     []*admin.Decoded
	users       []*apiv1.User
	groups      []*apiv1.Group
	audit       []*apiv1.AuditEvent
	zone        string
	dns         []*apiv1.DNSRecord
	routes      []*apiv1.Route
	exits       *apiv1.ListExitNodesResponse
	k8s         *apiv1.ListK8SClustersResponse     // the page Kubernetes (release 0.47)
	workloads   *apiv1.ListWorkloadClassesResponse // the page Workloads (release 0.58)
	gatekeepers *apiv1.ListGatekeepersResponse     // the page Gatekeepers (release 0.60)
	services    *apiv1.ListDeviceServicesResponse  // the page Services (plan 61)
	settings    *apiv1.ListSettingsResponse
	nodes       *apiv1.ListNodesResponse // the network settings (the retention of the audit log)
	device      string                   // the device of the effective settings (the page Client settings)
	profiles    []*apiv1.Profile
	access      *apiv1.ListAccessRequestsResponse // the page Devices (release 0.22)
	backups     *apiv1.GetBackupStatusResponse    // the dashboard: a change of a backup target waits (plan 44 §3.3)
	approvals   *apiv1.GetApprovalsResponse       // the dashboard: a lowering of the approval requirements waits (plan 50)
	since       string                            // the span of the audit page (audit list -since; plan 55 §6)
	removed     bool                              // the page Users also shows the removed users (user list -removed)
	// servicesErr is the error of DeviceServices on the page Devices (admin.ServiceIdentitiesOf decides).
	servicesErr error
}

// fetch gets the data of a page. It asks only for what the page needs.
func (s *Server) fetch(r *http.Request, page string) (*lists, error) {
	q := r.URL.Query()
	l := &lists{since: strings.TrimSpace(q.Get("since")), removed: q.Get("removed") != ""}
	if l.since == "" {
		l.since = "24h"
	}
	err := s.do(r, func(ctx context.Context) error {
		var errs []error
		note := func(what string, err error) {
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", what, err))
			}
		}
		var err error
		l.devices, err = s.b.Hosts(ctx)
		note("devices", err)
		cs, err := s.b.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
		note("change sets", err)
		for _, g := range cs {
			l.changes = append(l.changes, admin.Decode(g))
		}
		switch page {
		case "users":
			if l.removed {
				l.users, err = s.b.AllUsers(ctx)
			} else {
				l.users, err = s.b.Users(ctx)
			}
			note("users", err)
		case "changes", "advanced": // the changes show the logins of the authors
			l.users, err = s.b.Users(ctx)
			note("users", err)
		case "groups":
			l.groups, err = s.b.Groups(ctx)
			note("groups", err)
			l.users, err = s.b.Users(ctx)
			note("users", err)
		case "devices":
			l.groups, err = s.b.Groups(ctx)
			note("groups", err)
			// A server node before release 0.22 has no access requests: the page hides the section.
			if l.access, err = s.b.AccessRequests(ctx); !errors.Is(err, admin.ErrOlderServer) {
				note("access requests", err)
			}
			l.users, err = s.b.Users(ctx)
			note("users", err)
			l.profiles, err = s.b.Profiles(ctx)
			note("profiles", err)
			l.nodes, err = s.b.Nodes(ctx) // the strict outbound of the server nodes
			note("server nodes", err)
			l.services, l.servicesErr = s.b.DeviceServices(ctx, false) // plan 61 §10: the identities of the services
		case "dashboard":
			l.users, err = s.b.Users(ctx)
			note("users", err)
			l.nodes, err = s.b.Nodes(ctx)
			note("server nodes", err)
			if b, err := s.b.BackupStatus(ctx); err == nil { // older server nodes: no item
				l.backups = b
			}
			if a, err := s.b.Approvals(ctx); err == nil { // older server nodes: no item
				l.approvals = a
			}
		case "audit":
			span, err := parseDuration(l.since, auditSpan)
			if err != nil || span == 0 {
				note("span", errors.New("a duration such as 90m, 24h or 30d"))
				span = auditSpan
			}
			l.audit, err = s.b.AuditEvents(ctx, s.o.Now().Add(-span))
			note("audit", err)
			l.nodes, err = s.b.Nodes(ctx)
			note("retention", err)
		default:
			note(page, s.fetchNetwork(ctx, page, l))
		}
		return errors.Join(errs...)
	})
	return l, err
}

// badge is the number of waiting devices (pending and quarantined, question 580) and of the proposals that wait for this user (plans/20, question 80).
func badge(l *lists, userID string) string {
	var w admin.Waiting
	for _, d := range l.devices {
		if st := d.GetState(); st == apiv1.DeviceState_DEVICE_STATE_PENDING || st == apiv1.DeviceState_DEVICE_STATE_QUARANTINED {
			w.Devices++
		}
	}
	for _, c := range l.changes {
		if c.WaitsFor(userID) {
			w.Proposals++
		}
	}
	return badgeText(w)
}

// badgeText is the text of the badge of the counts.
func badgeText(w admin.Waiting) string {
	var parts []string
	if w.Devices > 0 {
		parts = append(parts, plural(w.Devices, "waiting device", labels.WaitingDevices))
	}
	if w.Proposals > 0 {
		parts = append(parts, plural(w.Proposals, "proposal waits for you", "proposals wait for you"))
	}
	return strings.Join(parts, " · ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// listView is the data of a list page.
type listView struct {
	Page      string
	Query     string
	State     string   // the state filter of the devices (release 0.27): current, waiting, a state, all
	States    []string // its values; empty: the page has no state filter
	Hidden    int      // the devices that the state filter hides
	Columns   []string
	Rows      []listRow
	Empty     string
	Groups    []string // the names of the groups (for the forms of the server nodes)
	Intro     string   // a line above the list (for example the zone of the DNS records)
	Hosts     []string // the names of the devices and server nodes (for the forms of the routes and exit nodes)
	Exits     []string // the names of the exit nodes (for the forms of the offers)
	Profiles  []string
	Users     []string     // the logins (for the form of the join tokens)
	Retention string       // the retention of the audit log in days (the page Audit)
	Since     string       // the span of the page Audit (audit list -since)
	Removed   bool         // the page Users shows the removed users (user list -removed)
	Keys      []settingKey // the catalogue of the client settings
	Device    string       // the device of the effective settings
	Effective []string     // its effective settings and conflicts
	// Fields and Checks are empty: the create forms share the parts of the edit forms of the rows.
	Fields map[string]string
	Checks map[string]bool
	// Access: the access requests (the page Devices, release 0.22).
	Access *apiv1.ListAccessRequestsResponse
	// The page of the list (plan 67 B5): the row whose actions show (open=), the count of all rows, the first and
	// the last row of this page, the numbers of this, the previous and the next page (0: none).
	Open               string
	OpenRow            *listRow
	Inline             bool // a short list: the actions of all rows are on the page
	Total, First, Last int
	PageNo, Prev, Next int
	keep               url.Values // the filter of the page, for the links
}

type listRow struct {
	ID          string
	Key         string // the unique key of the row on the page (the ID; plan 67 B5)
	Cells       []string
	Class       string  // warn or error
	Details     []field // all fields
	Kind        string  // device, node, user, group: the actions of the row
	State       string
	Value       string            // the current value of the forms (a name, the logins, the groups)
	Waiting     bool              // the device waits for an approval
	Code        string            // the verification code
	Restricted  bool              // an auto-restricted device: approve promotes it
	Unconfirmed bool              // an OIDC device that no approver confirmed (S-16)
	Fields      map[string]string // the current values of an edit form (routes, exit nodes)
	Checks      map[string]bool   // the current check boxes of an edit form
}

func (s *Server) listPage(page, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d, l, ok := s.adminPage(w, r, page, title)
		if !ok {
			return
		}
		d.Refresh = refreshOverview
		if page == "audit" { // GUI-06: the events of a long span; a new event is not urgent
			d.Refresh = refreshSlow
		}
		l.device = r.URL.Query().Get("device")
		if page == "settings" && l.device != "" {
			if err := s.do(r, func(ctx context.Context) (err error) { l.settings, err = s.b.Settings(ctx, l.device); return err }); err != nil {
				d.Error = addErr(d.Error, "settings of "+l.device, err)
			}
		}
		v := s.rows(page, l, r.URL.Query().Get("q"), r.URL.Query().Get("state"))
		v.paginate(r.URL.Query())
		d.Page = v
		s.pages.renderStatus(w, r, "list", d, http.StatusOK)
	}
}

// deviceFilter applies the state filter of the devices (release 0.27; default: all but the revoked devices).
func (v *listView) deviceFilter(all []*apiv1.Device, state string) []*apiv1.Device {
	state, err := admin.ParseDeviceStateFilter(state)
	if err != nil {
		state = "current"
	}
	v.State, v.States = state, admin.DeviceStateFilters
	var out []*apiv1.Device
	for _, d := range all {
		if admin.MatchDeviceState(d, state) {
			out = append(out, d)
		} else {
			v.Hidden++
		}
	}
	return out
}

func (s *Server) rows(page string, l *lists, query, state string) *listView {
	v := &listView{Page: page, Query: query, Since: l.since, Removed: l.removed}
	now := s.o.Now()
	names := l.names() // GUI review 0.54 (R2 M8): the details show "name (ID)", not only the ID
	switch page {
	case "devices":
		v.Columns, v.Empty = []string{"Name", "State", "IPv4", "Code", "Owner", "Groups", "Seen"}, "No devices."
		for _, g := range l.groups {
			v.Groups = append(v.Groups, g.GetName())
		}
		v.Access = l.access
		for _, u := range l.users {
			v.Users = append(v.Users, u.GetLogin())
		}
		for _, p := range l.profiles {
			v.Profiles = append(v.Profiles, p.GetName())
		}
		for _, d := range v.deviceFilter(l.devices, state) {
			state := labels.State(d.GetState())
			if d.GetCustomSettings() {
				state += ", custom settings"
			}
			if d.GetUnmanagedLifetimeMs() > 0 {
				state += ", unmanaged"
			}
			if d.GetServerNode() {
				state += ", server node"
			}
			if t := admin.K8sServiceText(d); t != "" { // release 0.47 (plan 56)
				state += ", " + t
			}
			if t := admin.WorkloadInstanceText(d); t != "" { // plan 73
				state += ", " + t
			}
			if ms := d.GetRestrictedUntilMs(); ms > 0 {
				state += ", restricted until " + time.UnixMilli(ms).Local().Format(time.DateTime)
			}
			if t := admin.RestrictionText(d); t != "" { // plan 79 §4.10: the texts are in the details
				state += ", " + t
			}
			if k := admin.WeakKeyText(d); k != "" { // ADR-0062, S-66: only the weaker protections
				state += ", keys: " + k
			}
			if k := admin.KillSwitchText(d); k != "" { // release 0.35 (plan 28): Android, not complete
				state += ", kill switch: " + k
			}
			if f := admin.HostFirewallText(d); f != "" { // release 0.41 (plan 54): a gateway or an exit node
				state += ", firewall: " + f
			}
			if o := admin.RouteOverlapText(d.GetRouteOverlaps()); o != "" { // questions 534, 535
				state += ", " + o
			}
			idle := admin.IdleText(d, now) // release 0.28 (plan 35)
			if idle != "" {
				state += ", " + stateNote(idle)
			}
			row := listRow{ID: d.GetId(), Cells: []string{d.GetName(), state, d.GetIp4(), dash(d.GetVerificationCode()),
				ownerText(d.GetOwner(), names), dash(strings.Join(d.GetGroups(), ", ")), dash(admin.PresenceText(d, now))},
				Details: msgFields(d, names), Kind: "device",
				State: labels.State(d.GetState()), Value: d.GetName(), Code: d.GetVerificationCode(),
				Fields: map[string]string{"groups": strings.Join(d.GetDeviceGroups(), " "), "idle": idle,
					"ownidle": limitField(d.GetOwnIdleMs()), "ownconfirm": limitField(d.GetOwnConfirmMs()),
					"limits": "idle " + limitLayer(d.GetIdleLimitMs(), d.GetIdleLayer()) + ", confirmation " +
						limitLayer(d.GetConfirmLimitMs(), d.GetConfirmLayer())},
				Checks: map[string]bool{"confirmidle": idle != "" && strings.HasPrefix(d.GetOwner(), "profile:"),
					"service": strings.HasPrefix(d.GetOwner(), "profile:")}, // L6: the text of the limit form
				Unconfirmed: d.GetOidcUnconfirmed()}
			switch d.GetState() {
			case apiv1.DeviceState_DEVICE_STATE_PENDING, apiv1.DeviceState_DEVICE_STATE_QUARANTINED:
				row.Class, row.Waiting = "warn", true
			}
			row.Restricted = d.GetRestrictedUntilMs() > 0
			if d.GetServerNode() {
				row.Kind = "node"
				var own []string
				for _, g := range d.GetGroups() {
					if !strings.HasPrefix(g, "mg:") {
						own = append(own, g)
					}
				}
				row.Value = strings.Join(own, " ")
				// The strict outbound rules of the node: "on", "off", or "" when the list of the nodes has no value.
				for _, n := range l.nodes.GetNodes() {
					if n.GetId() == d.GetId() {
						row.Fields["strict"] = onOff(n.GetStrictOutbound())
					}
				}
			}
			v.Rows = append(v.Rows, row)
		}
		// Plan 61 §10: the identities of the services of devices, after the devices; no actions of a device.
		ids, err := admin.ServiceIdentitiesOf(l.services, l.servicesErr, v.State)
		if err != nil {
			v.Intro = "The identities of the services are not shown: " + err.Error()
		}
		for _, i := range ids {
			v.Rows = append(v.Rows, listRow{ID: i.Name, Kind: "serviceidentity", State: i.State, Value: i.Name,
				Cells: []string{i.Name, i.StateText(), dash(i.IP4), "-", i.Host, dash(strings.Join(i.Groups, ", ")), "-"}})
		}
	case "users":
		v.Columns, v.Empty = []string{"Login", "State", "Roles", "Devices", "Limits", "Name"}, "No users."
		for _, u := range l.users {
			checks := map[string]bool{}
			for _, r := range u.GetRoles() {
				checks[r] = true
			}
			state := u.GetState()
			if ms := u.GetRemovedMs(); ms > 0 {
				state = "removed " + time.UnixMilli(ms).Local().Format(time.DateOnly)
			}
			if l := u.GetIdpLapse(); l != "" { // GUI review 0.54 (R2 M12): not only in the fields
				state += ", IdP account lapsed: " + l
			}
			v.Rows = append(v.Rows, listRow{ID: u.GetId(), Cells: []string{u.GetLogin(), state,
				dash(admin.RolesText(u, ", ")), dash(admin.UserDevicesText(u)), dash(admin.EffectiveLimitsShort(u)), dash(u.GetDisplayName())}, Details: msgFields(u, names), Kind: "user", State: u.GetState(),
				Checks: checks, Fields: map[string]string{"idp": u.GetIdp(), "idpkey": u.GetIdpKey(), "name": u.GetLogin(),
					"ownidle": limitField(u.GetIdleMs()), "ownconfirm": limitField(u.GetConfirmMs()),
					"devicelimit": deviceLimitField(u.GetOwnDeviceLimit()), "devices": admin.UserDevicesText(u),
					"limits": admin.EffectiveLimitsText(u)}}) // plan 68 §5 (USE-14)
		}
	case "groups":
		v.Columns, v.Empty = []string{"Name", "Members", "Limits", "Description"}, "No groups."
		for _, g := range l.groups {
			v.Rows = append(v.Rows, listRow{ID: g.GetId(), Cells: []string{g.GetName(),
				plural(len(g.GetUsers()), "user", "users") + ", " + plural(len(g.GetDevices()), "device", "devices"),
				dash(admin.GroupLimitsText(g)), dash(g.GetDescription())}, Details: msgFields(g, names), Kind: "group",
				Value: strings.Join(g.GetUsers(), " "),
				Fields: map[string]string{"idp": g.GetIdp(), "idpvalue": g.GetIdpValue(), "name": g.GetName(),
					"ownidle": limitField(g.GetIdleMs()), "ownconfirm": limitField(g.GetConfirmMs())},
				Checks: map[string]bool{"idpapprove": g.GetIdpApprove()}})
		}
	case "certificates":
		v.Columns, v.Empty = []string{"Device", "State", "Valid until", "Remaining"}, "No devices."
		devs := v.deviceFilter(l.devices, state)
		slices.SortStableFunc(devs, func(a, b *apiv1.Device) int {
			return cmpNotAfter(a.GetOperationalNotAfterMs(), b.GetOperationalNotAfterMs())
		})
		for _, d := range devs {
			until, rest, class := "-", "-", ""
			if ms := d.GetOperationalNotAfterMs(); ms > 0 {
				t := time.UnixMilli(ms)
				until, rest = localTime(ms), short(t.Sub(now))
				if t.Sub(now) < 24*time.Hour {
					class, rest = "warn", rest+": ends in less than 24 hours"
				}
			}
			// GUI review 0.54 (R2 M2): the details of a certificate, not all fields of the device.
			cert := []field{{Name: "valid until", Value: until}, {Name: "owner", Value: dash(d.GetOwner())},
				{Name: "address", Value: dash(d.GetIp4())},
				{Name: "last seen", Value: dash(admin.PresenceText(d, now))}}
			v.Rows = append(v.Rows, listRow{ID: d.GetId(), Cells: []string{d.GetName(), labels.State(d.GetState()), until, rest},
				Class: class, Details: cert})
		}
	case "audit":
		v.Columns, v.Empty = []string{"Time", "Action", "Actor", "Target"}, "No events in the last "+l.since+"."
		if ms := l.nodes.GetAuditRetentionMs(); ms > 0 {
			v.Retention = fmt.Sprint(ms / (24 * time.Hour.Milliseconds()))
		}
		events := slices.Clone(l.audit)
		slices.SortStableFunc(events, func(a, b *apiv1.AuditEvent) int { return int(b.GetTimeMs() - a.GetTimeMs()) })
		for _, e := range events {
			row := listRow{Cells: []string{localTime(e.GetTimeMs()), actionText(e.GetAction()),
				e.GetActor(), e.GetTarget()}, Details: details(e)}
			if strings.HasPrefix(e.GetAction(), "alert.") {
				row.Class = "error"
			}
			v.Rows = append(v.Rows, row)
		}
	default:
		s.networkRows(page, l, v)
	}
	if q := strings.ToLower(strings.TrimSpace(query)); q != "" {
		v.Rows = slices.DeleteFunc(v.Rows, func(r listRow) bool {
			return !strings.Contains(strings.ToLower(strings.Join(r.Cells, " ")), q)
		})
	}
	return v
}

// change asks the node for the review of the operations and shows the review page (plans/19). After the
// confirmation, the GUI signs and submits; a change that needs a second admin becomes a proposal.
// verb is the text of the button of the review (Apply, Remove, Cancel, …): each change names it (GUI review 0.54).
func (s *Server) change(w http.ResponseWriter, r *http.Request, back, verb, title, note string, ops ...*raftv1.Operation) {
	s.changeFor(w, r, back, "", verb, title, note, ops...)
}

// changeFor is change with the name of the object of the change (a device, a user): a critical change without a
// second approver and a step-up needs it typed (question 581).
func (s *Server) changeFor(w http.ResponseWriter, r *http.Request, back, object, verb, title, note string,
	ops ...*raftv1.Operation) {
	s.changeDetail(w, r, back, object, verb, title, note, nil, ops...)
}

// changeWith is change with a detail of the review: a long value (the recipients of the backups) in the body, not in
// the title (GUI review 0.54, R4 M5).
func (s *Server) changeWith(w http.ResponseWriter, r *http.Request, back, verb, title, note string, dt *detail,
	ops ...*raftv1.Operation) {
	s.changeDetail(w, r, back, "", verb, title, note, dt, ops...)
}

func (s *Server) changeDetail(w http.ResponseWriter, r *http.Request, back, object, verb, title, note string, dt *detail,
	ops ...*raftv1.Operation) {
	var effects *apiv1.Effects
	var p Pending
	var who *apiv1.WhoAmIResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		if reason := who.GetReadOnlyReason(); reason != "" { // the node refuses it too (release 0.27)
			return errors.New(reason)
		}
		effects, p, err = s.b.Prepare(ctx, ops...)
		return err
	})
	if err != nil {
		fail(w, r, back, title+": "+errText(err))
		return
	}
	id := s.addReview(r, s.changeReview(&review{title: title, verb: verb, note: note, detail: dt, back: back, effects: effects,
		object: object}, title,
		p, who))
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// changeReview sets the run of a review of an own change set; under the policy webauthn for its risk class, the
// approval waits for a passkey assertion (F21).
func (s *Server) changeReview(rv *review, title string, p Pending, who *apiv1.WhoAmIResponse) *review {
	rv.author, rv.own = true, true // an own change set
	pp, ok := p.(PasskeyPending)
	if ok && admin.NeedsPasskey(rv.effects, true, who.GetStepUpCritical()) {
		rv.passkeyApprove = true
		rv.passkeyBegin = func(ctx context.Context) ([]byte, error) {
			a, err := pp.Begin(ctx)
			if err != nil {
				return nil, err
			}
			s.mu.Lock()
			rv.asserted, rv.assertion = a, nil
			s.mu.Unlock()
			return a.Challenge(), nil
		}
	}
	rv.eachChange = ok && admin.NeedsStepUpForChange(rv.effects, true, who.GetStepUpEachChange()) &&
		!rv.passkeyApprove
	rv.run = func(ctx context.Context) (result, error) {
		s.mu.Lock()
		a, assertion, password, code := rv.asserted, rv.assertion, rv.password, rv.code
		rv.password, rv.code = "", ""
		s.mu.Unlock()
		if a != nil && assertion != nil {
			return submitResult(ctx, title, submitFunc(func(ctx context.Context) (uint64, error) { return a.Submit(ctx, assertion) }))
		}
		if rv.eachChange {
			return submitResult(ctx, title, submitFunc(func(ctx context.Context) (uint64, error) {
				a, err := pp.Begin(ctx)
				if err != nil {
					return 0, err
				}
				if err := s.b.StepUpFor(ctx, a.ChangeSetHash(), password, code); err != nil {
					return 0, fmt.Errorf("step-up: %w", err)
				}
				if s.o.OnLogin != nil {
					if err := s.o.OnLogin(); err != nil {
						return 0, err
					}
				}
				return a.Submit(ctx, nil)
			}))
		}
		return submitResult(ctx, title, p)
	}
	return rv
}

type submitFunc func(ctx context.Context) (uint64, error)

func (f submitFunc) Submit(ctx context.Context) (uint64, error) { return f(ctx) }

// submitResult signs and submits a prepared change set; a change that needs a second admin becomes a proposal.
func submitResult(ctx context.Context, title string, p Pending) (result, error) {
	rev, err := p.Submit(ctx)
	var proposed *admin.ProposedError
	if errors.As(err, &proposed) {
		return result{notice: fmt.Sprintf("%s: proposed as %s; it waits for the approval of %s.", title, proposed.ID,
			proposed.Needs())}, nil
	}
	var signing *admin.SigningError
	if errors.As(err, &signing) { // a change of the cluster manifest (plans/23): the voter nodes sign it
		return result{notice: fmt.Sprintf("%s: approved as %s; it is applied when the voter nodes signed the next "+
			"manifest (some seconds; Changes shows it).", title, signing.ID)}, nil
	}
	if err != nil {
		return result{}, err
	}
	return result{notice: fmt.Sprintf("%s: applied, revision %d.", title, rev)}, nil
}

// device finds a host of the network by its ID (the server checks the change again).
func (s *Server) device(r *http.Request, id string) (*apiv1.Device, []*apiv1.Group, error) {
	var devs []*apiv1.Device
	var groups []*apiv1.Group
	err := s.do(r, func(ctx context.Context) (err error) {
		if devs, err = s.b.Hosts(ctx); err != nil {
			return err
		}
		groups, err = s.b.Groups(ctx)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	for _, d := range devs {
		if d.GetId() == id {
			return d, groups, nil
		}
	}
	return nil, nil, fmt.Errorf("no device has the ID %q; nothing changed (it was removed, or the list is old: load the page again)", id)
}

// deviceAction: approve, reject, revoke, rename a device; groups and strict outbound of a server node (plan 26).
func (s *Server) deviceAction(w http.ResponseWriter, r *http.Request) {
	const back = "/devices"
	d, groups, err := s.device(r, r.PathValue("id"))
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	name, id, state := d.GetName(), d.GetId(), d.GetState()
	waiting := state == apiv1.DeviceState_DEVICE_STATE_PENDING || state == apiv1.DeviceState_DEVICE_STATE_QUARANTINED
	action := r.PathValue("action")
	if (d.GetServerNode() && action != "groups" && action != "outbound") || (!d.GetServerNode() && action == "outbound") {
		fail(w, r, back, "This action is not for "+name+".")
		return
	}
	switch action {
	case "approve":
		if d.GetRestrictedUntilMs() > 0 { // auto-restricted (release 0.17): the approval promotes it
			s.changeFor(w, r, back, name, "Promote", "Promote device "+name, "The device gets the groups of its owner or profile.",
				admin.Op(&raftv1.ApproveDevice{DeviceId: id}))
			return
		}
		if !waiting {
			fail(w, r, back, name+" does not wait for an approval.")
			return
		}
		note := ""
		if c := d.GetVerificationCode(); c != "" {
			note = "Compare the verification code with the code on the device: " + c
		}
		op := &raftv1.ApproveDevice{DeviceId: id}
		// Plan 47 §7.5: the attestation of the approval, when the network requires it: the code that the approver typed.
		var att *apiv1.Document
		if err := s.do(r, func(ctx context.Context) (err error) { att, err = s.b.ApprovalAttestation(ctx); return err }); err != nil {
			fail(w, r, back, "Approve: "+errText(err))
			return
		}
		if att != nil {
			code := strings.TrimSpace(r.PostFormValue("code"))
			if code == "" {
				fail(w, r, back, "The network requires the verification code: compare it with the person and type it "+
					"(\""+att.GetTitle()+"\"); nothing changed.")
				return
			}
			op.AttestationHash, op.VerificationCode = att.GetHash(), statemodel.NormalCode(code)
			note = att.GetTitle() + ": " + att.GetText()
		}
		s.changeFor(w, r, back, name, "Approve", "Approve device "+name, note, admin.Op(op))
	case "confirm-idle": // release 0.28 (plan 35): a service device
		if !strings.HasPrefix(d.GetOwner(), "profile:") {
			fail(w, r, back, name+" is a user device: a login of its owner on the device confirms it.")
			return
		}
		s.confirmIdle(w, r, d)
	case "confirm-oidc": // S-16
		s.changeFor(w, r, back, name, "Confirm", "Confirm the OIDC device "+name, "The roles of its user count on this device. Confirm only "+
			"a device that its user enrolled (ask the user; compare the time of the enrollment).",
			admin.Op(&raftv1.ConfirmOidcDevice{DeviceId: id}))
	case "reject":
		if !waiting {
			fail(w, r, back, name+" does not wait for an approval (to remove it: revoke).")
			return
		}
		s.changeFor(w, r, back, name, "Reject", "Reject device "+name, "A rejection revokes the device; it can not be rolled back.",
			admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}))
	case "revoke":
		if state == apiv1.DeviceState_DEVICE_STATE_REVOKED {
			fail(w, r, back, name+" is revoked already.")
			return
		}
		s.changeFor(w, r, back, name, "Revoke", "Revoke device "+name, "A revocation can not be rolled back; the device must join again.",
			admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: "revoked"}))
	case "revoke-local": // plan 55 §6: device revoke -local, not a change set; the name typed again
		if state == apiv1.DeviceState_DEVICE_STATE_REVOKED {
			fail(w, r, back, name+" is revoked already.")
			return
		}
		if strings.TrimSpace(r.PostFormValue("confirm")) != name {
			fail(w, r, back, "Revoke on this node: type the name of the device ("+name+"); nothing changed.")
			return
		}
		var committed bool
		if err := s.do(r, func(ctx context.Context) (err error) { committed, err = s.b.RevokeDeviceLocal(ctx, name); return err }); err != nil {
			fail(w, r, back, withHint("Revoke on this node: "+errText(err), " (it needs a step-up: the page Account)"))
			return
		}
		if committed {
			redirect(w, r, back, name+": revoked in the cluster.")
		} else {
			redirect(w, r, back, name+": revoked on this node. The cluster gets the revocation when it has quorum again.")
		}
	case "rename":
		v := strings.TrimSpace(r.PostFormValue("name"))
		if v == "" || v == name {
			fail(w, r, back, "Rename: a new name is necessary; nothing changed.")
			return
		}
		s.changeFor(w, r, back, name, "Rename", "Rename device "+name+" to "+v, "", admin.Op(&raftv1.RenameDevice{DeviceId: id, Name: v}))
	case "suspend", "activate":
		to := map[string]string{"suspend": "suspended", "activate": "active"}[action]
		if (action == "suspend") != (state == apiv1.DeviceState_DEVICE_STATE_ACTIVE) ||
			(action == "activate" && state != apiv1.DeviceState_DEVICE_STATE_SUSPENDED) {
			fail(w, r, back, name+" is "+labels.State(state)+": nothing changed.")
			return
		}
		note := "The device keeps its address and its groups; its certificates go on the blocklist until it is active again."
		if action == "activate" {
			note = "The device gets a certificate again at its next renewal."
		}
		s.changeFor(w, r, back, name, strings.ToUpper(action[:1])+action[1:], strings.ToUpper(action[:1])+action[1:]+" device "+name, note,
			admin.Op(&raftv1.SetDeviceState{DeviceId: id, State: to}))
	case "groups":
		var ids, names []string
		for _, g := range listInput(r.PostFormValue("groups")) {
			gid := ""
			for _, x := range groups {
				if x.GetName() == g {
					gid = x.GetId()
				}
			}
			if gid == "" {
				fail(w, r, back, "No group "+g+"; nothing changed.")
				return
			}
			ids, names = append(ids, gid), append(names, g)
		}
		if !d.GetServerNode() {
			s.changeFor(w, r, back, name, "Apply", "Groups of the device "+name, beforeAfter(d.GetDeviceGroups(), names)+
				" The complete list of the groups of the device itself; the groups of its owner or profile come too.",
				admin.Op(&raftv1.SetDeviceGroups{DeviceId: id, GroupIds: ids}))
			return
		}
		own := slices.DeleteFunc(slices.Clone(d.GetGroups()), func(g string) bool { return strings.HasPrefix(g, "mg:") })
		op := &raftv1.SetNodeGroups{NodeId: id, GroupIds: ids}
		s.changeFor(w, r, back, name, "Apply", "Groups of the server node "+name, beforeAfter(own, names), admin.Op(op))
	case "outbound":
		v := r.PostFormValue("strict")
		if v != "on" && v != "off" {
			fail(w, r, back, "Strict outbound: on or off; nothing changed.")
			return
		}
		s.changeFor(w, r, back, name, turn(v == "on"), "Strict outbound of the server node "+name+": "+v, "",
			admin.Op(&raftv1.SetNodeStrictOutbound{NodeId: id, Strict: v == "on"}))
	default:
		http.NotFound(w, r)
	}
}

// userAction: disable or enable a user.
func (s *Server) userAction(w http.ResponseWriter, r *http.Request) {
	const back = "/users"
	var users []*apiv1.User
	if err := s.do(r, func(ctx context.Context) (err error) { users, err = s.b.Users(ctx); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	i := slices.IndexFunc(users, func(u *apiv1.User) bool { return u.GetId() == r.PathValue("id") })
	if i < 0 {
		fail(w, r, back, "No user "+r.PathValue("id")+".")
		return
	}
	u := users[i]
	switch r.PathValue("action") {
	case "disable":
		if u.GetState() == "disabled" {
			fail(w, r, back, u.GetLogin()+" is disabled already.")
			return
		}
		s.changeFor(w, r, back, u.GetLogin(), "Disable", "Disable user "+u.GetLogin(), "", admin.Op(&raftv1.SetUserState{UserId: u.GetId(), State: "disabled"}))
	case "enable":
		if u.GetState() == "active" {
			fail(w, r, back, u.GetLogin()+" is active already.")
			return
		}
		s.changeFor(w, r, back, u.GetLogin(), "Enable", "Enable user "+u.GetLogin(), "", admin.Op(&raftv1.SetUserState{UserId: u.GetId(), State: "active"}))
	case "remove": // question 176: a tombstone; the login is free again
		s.changeFor(w, r, back, u.GetLogin(), "Remove", "Remove user "+u.GetLogin(), "The devices and the open tokens of the user are revoked, and "+
			"the credentials deleted; this can not be rolled back. The login is free for a new user. A policy that "+
			"names user:"+u.GetLogin()+" must change first.", admin.Op(&raftv1.RemoveUser{UserId: u.GetId()}))
	case "idp":
		s.userIdp(w, r, u)
	case "remove-credentials": // release 0.36 (plan 32 §2.11): a user of an IdP
		s.changeFor(w, r, back, u.GetLogin(), "Remove", "Remove the password and TOTP of "+u.GetLogin(), "The password, the TOTP secret and the "+
			"recovery codes of Magrathea go; the user logs in with the IdP. The passkeys stay. This can not be "+
			"rolled back.", admin.Op(&raftv1.RemoveLocalCredentials{UserId: u.GetId()}))
	case "roles":
		roles := formRoles(r)
		s.changeFor(w, r, back, u.GetLogin(), "Apply", "Roles of "+u.GetLogin()+": "+dash(strings.Join(roles, ", ")),
			"Without a role, the user has only the own devices.", admin.Op(&raftv1.SetUserRoles{UserId: u.GetId(), Roles: roles}))
	default:
		http.NotFound(w, r)
	}
}

// groupUsers sets the users of a group (plan 26); the device members stay.
func (s *Server) groupUsers(w http.ResponseWriter, r *http.Request) {
	const back = "/groups"
	var groups []*apiv1.Group
	var users []*apiv1.User
	var devs []*apiv1.Device
	err := s.do(r, func(ctx context.Context) (err error) {
		if groups, err = s.b.Groups(ctx); err != nil {
			return err
		}
		if users, err = s.b.Users(ctx); err != nil {
			return err
		}
		devs, err = s.b.Hosts(ctx)
		return err
	})
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	i := slices.IndexFunc(groups, func(g *apiv1.Group) bool { return g.GetId() == r.PathValue("id") })
	if i < 0 {
		fail(w, r, back, "No group "+r.PathValue("id")+".")
		return
	}
	g := groups[i]
	op := &raftv1.SetGroupMembers{GroupId: g.GetId()}
	logins := listInput(r.PostFormValue("users"))
	for _, login := range logins {
		j := slices.IndexFunc(users, func(u *apiv1.User) bool { return u.GetLogin() == login })
		if j < 0 {
			fail(w, r, back, "No user "+login+"; nothing changed.")
			return
		}
		op.UserIds = append(op.UserIds, users[j].GetId())
	}
	// SetGroupMembers replaces both lists: the device members stay (as in the TUI).
	for _, name := range g.GetDevices() {
		for _, d := range devs {
			if d.GetName() == name && !d.GetServerNode() {
				op.DeviceIds = append(op.DeviceIds, d.GetId())
			}
		}
	}
	s.changeFor(w, r, back, g.GetName(), "Apply", "Users of the group "+g.GetName(), beforeAfter(g.GetUsers(), logins),
		admin.Op(op))
}

// beforeAfter is the note of a review that replaces a list (groups, users): the names before and after the change
// (GUI review 0.54, R2 B2).
func beforeAfter(before, after []string) string {
	list := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strings.Join(slices.Sorted(slices.Values(l)), ", ")
	}
	return "Before: " + list(before) + ". After: " + list(after) + "."
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// cmpNotAfter sorts the earliest end first; devices without a certificate last.
func cmpNotAfter(a, b int64) int {
	switch {
	case a == b:
		return 0
	case a == 0:
		return 1
	case b == 0:
		return -1
	case a < b:
		return -1
	}
	return 1
}

// limitLayer is an effective limit with the layer that sets it: "7 days (profile)", "off".
func limitLayer(ms int64, layer string) string {
	if layer == "" {
		return admin.LimitText(ms)
	}
	return admin.LimitText(ms) + " (" + layer + ")"
}

// actionText is an audit action in words: "alert.login_failed" is "Alert: login failed", "device.enroll" is
// "device enroll". The details keep the action as it is.
func actionText(a string) string {
	if rest, ok := strings.CutPrefix(a, "alert."); ok {
		return "Alert: " + words(strings.ReplaceAll(rest, ".", " "))
	}
	return words(strings.ReplaceAll(a, ".", " "))
}

// details are all fields of a message, for the details of a row.
func details(m proto.Message) []field { return msgFields(m, nil) }

// names are the names of the IDs in the lists of a page (users, groups, devices and server nodes, profiles, routes).
func (l *lists) names() admin.Names {
	n := admin.Names{}
	for _, u := range l.users {
		n[u.GetId()] = u.GetLogin()
	}
	for _, g := range l.groups {
		n[g.GetId()] = g.GetName()
	}
	for _, d := range l.devices {
		n[d.GetId()] = d.GetName()
	}
	for _, p := range l.profiles {
		n[p.GetId()] = p.GetName()
	}
	for _, r := range l.routes {
		n[r.GetId()] = r.GetName()
	}
	return n
}

// ownerText is the owner of a device for the table: "profile:<name>" for "profile:<ID>" (GUI review 0.54, R2 M8).
func ownerText(owner string, names admin.Names) string {
	if id, ok := strings.CutPrefix(owner, "profile:"); ok && names[id] != "" {
		return "profile:" + names[id]
	}
	return owner
}

// listInput reads a list of names: separated by spaces or commas; "-" for none.
func listInput(v string) []string {
	if strings.TrimSpace(v) == "-" {
		return nil
	}
	return strings.Fields(strings.ReplaceAll(v, ",", " "))
}

// userRoles are the roles of a user (plans/13), in the order of the forms.
var userRoles = labels.RoleNames()

// formRoles are the checked roles of a form.
func formRoles(r *http.Request) []string {
	var out []string
	for _, role := range userRoles {
		if r.PostFormValue("role-"+role) != "" {
			out = append(out, role)
		}
	}
	return out
}

// userCreate adds a user (as magrathea admin user create); the invitation is a join token for the user.
func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	const back = "/users"
	login := strings.TrimSpace(r.PostFormValue("login"))
	if login == "" {
		fail(w, r, back, "A user needs a login; nothing changed.")
		return
	}
	id, err := s.b.NewID(ids.User)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	s.change(w, r, back, "Add", "Add the user "+login, "Then invite the user: Profiles and tokens, a join token for the user.",
		admin.Op(admin.NewUser(id, login, r.PostFormValue("name"), formRoles(r))))
}

// groupCreate makes a group (as magrathea admin group create).
func (s *Server) groupCreate(w http.ResponseWriter, r *http.Request) {
	const back = "/groups"
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		fail(w, r, back, "A group needs a name; nothing changed.")
		return
	}
	id, err := s.b.NewID(ids.Group)
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	s.changeFor(w, r, back, name, "Add", "Add the group "+name, "Next: give the group to users (\"Set the users\" on the page "+
		"Groups), to devices (the page Devices) or to profiles (the page Profiles and tokens). The policy uses it as group:"+
		name+".", admin.Op(&raftv1.CreateGroup{Id: id, Name: name,
		Description: strings.TrimSpace(r.PostFormValue("description"))}))
}

// auditRetention sets the retention of the audit log (as magrathea admin audit retention; less than 365 days:
// high).
func (s *Server) auditRetention(w http.ResponseWriter, r *http.Request) {
	const back = "/audit"
	days, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(r.PostFormValue("days")), "d"))
	if err != nil || days < 30 {
		fail(w, r, back, "The retention is at least 30 days; nothing changed.")
		return
	}
	s.change(w, r, back, "Apply", fmt.Sprintf("Keep the audit events for %d days", days), "",
		admin.Op(&raftv1.SetAuditRetention{RetentionMs: int64(days) * 24 * time.Hour.Milliseconds()}))
}
