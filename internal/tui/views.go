package tui

import (
	"fmt"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/textsafe"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// row is one line of a list: its cells, the text of its details, and an optional style.
type row struct {
	item    any // the object of the row, for the actions
	cells   []string
	details func() []string
	style   *lipgloss.Style
}

func (m *model) body() []string {
	if m.active == tabDevice {
		return scrolled(m.deviceView(), m.scroll[tabDevice])
	}
	if !m.loggedIn() {
		if !m.data.who.GetHasCredentials() {
			return []string{"No credentials yet: magrathea credential setup"}
		}
		return []string{"Not logged in. Press L to log in."}
	}
	if m.active == tabPolicy {
		return scrolled(m.policyView(), m.scroll[tabPolicy])
	}
	if m.active == tabFeatures {
		return scrolled(m.featuresView(), m.scroll[tabFeatures])
	}
	if !m.fetchedFor(m.active) {
		return []string{stDim.Render("loading …")}
	}
	rows := m.rows()
	if m.details {
		c := min(m.cursor[m.active], len(rows)-1)
		if c < 0 {
			return nil
		}
		return scrolled(rows[c].details(), m.scroll[m.active])
	}
	if len(rows) == 0 {
		if m.filter.Value() != "" {
			return []string{stDim.Render("No rows match the filter.")}
		}
		return []string{stDim.Render(emptyText[m.active])}
	}
	return m.table(m.columns(), rows)
}

var emptyText = map[tab]string{
	tabDevices: "No devices.", tabUsers: "No users.", tabGroups: "No groups.", tabCerts: "No devices.",
	tabAudit: "No events in the last 24 hours.", tabChanges: "No proposals.",
}

func (m *model) fetchedFor(t tab) bool {
	name := map[tab]string{tabDevices: "devices", tabCerts: "devices", tabUsers: "users", tabGroups: "groups",
		tabPolicy: "policy", tabAudit: "audit", tabChanges: "change sets", tabFeatures: "features"}[t]
	return m.data.fetched[name]
}

func scrolled(lines []string, off int) []string {
	if off >= len(lines) {
		off = max(len(lines)-1, 0)
	}
	return lines[off:]
}

// deviceView is the client view (plans/20): this device, its certificates and the Nebula tunnels.
func (m *model) deviceView() []string {
	st := m.data.status
	if st == nil {
		return []string{stDim.Render("loading …")}
	}
	now := m.o.Now()
	out := []string{
		stHeader.Render("This device"),
		fmt.Sprintf("  Device:   %s (%s)", st.GetDeviceName(), st.GetDeviceId()),
		fmt.Sprintf("  Network:  %s", st.GetNetworkName()),
		fmt.Sprintf("  State:    %s", st.GetDeviceState()),
		"  Settings: " + map[bool]string{true: "custom (the advanced mode or your values; magrathea settings)",
			false: "as the admin set them"}[st.GetCustomSettings()],
	}
	for _, l := range devfeature.Notices(st.GetUpdates(), st.GetUpdateRefused()) {
		out = append(out, stWarn.Render("  "+l))
	}
	out = append(out, "", stHeader.Render("Certificates"))
	if len(st.GetCertificates()) == 0 {
		out = append(out, "  none")
	}
	for _, c := range st.GetCertificates() {
		until := time.UnixMilli(c.GetNotAfterMs())
		line := fmt.Sprintf("  %-12s %-28s valid until %s (%s)", c.GetKind(), strings.Join(c.GetAddresses(), " "),
			until.Local().Format(time.DateTime), short(until.Sub(now)))
		if c.GetInUse() {
			line += "  in use"
		}
		out = append(out, line)
	}
	if d := st.GetDns(); d != nil {
		out = append(out, "", stHeader.Render("DNS"))
		if d.GetMode() == "off" {
			out = append(out, "  off: "+d.GetReason())
		} else {
			out = append(out, fmt.Sprintf("  %s, zone %s, %s", d.GetMode(), d.GetZone(), plural(int(d.GetNames()), "name", "names")))
			if d.GetReason() != "" {
				out = append(out, "  "+d.GetReason())
			}
			if len(d.GetListen()) > 0 {
				out = append(out, "  stub resolver on "+strings.Join(d.GetListen(), " "))
			}
			if d.GetError() != "" {
				out = append(out, stWarn.Render("  stub resolver: "+d.GetError()))
			}
			if d.GetResolved() {
				out = append(out, "  "+d.GetResolvedDetail())
			} else {
				out = append(out, stWarn.Render("  not used: "+d.GetResolvedDetail()))
			}
		}
	}
	if e := st.GetExit(); e != nil && (e.GetMode() != "off" || len(e.GetExitNodes()) > 0) {
		out = append(out, "", stHeader.Render("Exit node"))
		active := e.GetActive()
		if active == "" {
			active = "none: " + e.GetReason()
		}
		sel := e.GetSelection()
		if sel == "" {
			sel = "default"
		}
		out = append(out, "  in use:   "+active,
			fmt.Sprintf("  offered:  %s (mode %s, selection %s)", strings.Join(e.GetExitNodes(), ", "), e.GetMode(), sel))
		if e.GetKillSwitch() {
			out = append(out, "  kill switch on: no traffic outside the tunnel")
		}
	}
	if dbg := m.data.debug; dbg != nil {
		out = append(out, "", stHeader.Render("Debug mode"))
		switch {
		case dbg.GetUntilMs() > 0:
			until := time.UnixMilli(dbg.GetUntilMs())
			line := fmt.Sprintf("  on until %s (%s), scopes %s", until.Local().Format(time.DateTime), short(until.Sub(now)),
				strings.Join(dbg.GetScopes(), ", "))
			if dbg.GetMcp() {
				line += ", also MCP sessions"
			}
			out = append(out, stWarn.Render(line))
		case dbg.GetServerUntilMs() > now.UnixMilli():
			out = append(out, stWarn.Render("  on until "+time.UnixMilli(dbg.GetServerUntilMs()).Local().Format(time.DateTime)+
				": an admin turned it on (a service device)"))
		default:
			out = append(out, "  off (D: on for 4 hours; magrathea debug on: more options)")
		}
		for i, q := range dbg.GetQueries() {
			if i == 5 {
				break
			}
			who := q.GetDebugger()
			if q.GetOrigin() != "" {
				who += " through " + q.GetOrigin()
			}
			out = append(out, fmt.Sprintf("  %s  %-8s %s", time.UnixMilli(q.GetTimeMs()).Local().Format(time.DateTime), q.GetScope(), who))
		}
	}
	if w := m.data.who; w.GetRecommendPasskeyStepUp() && slices.ContainsFunc(w.GetRoles(), func(r string) bool {
		return r == "owner" || r == "admin"
	}) {
		out = append(out, "", stWarn.Render("Each owner and admin has a passkey: critical changes can need a step-up with a passkey: "+
			"magrathea admin auth step-up-critical webauthn (question 133)"))
	}
	if w := m.data.who; w.GetRecommendEachChange() && slices.ContainsFunc(w.GetRoles(), func(r string) bool {
		return r == "owner" || r == "admin"
	}) {
		out = append(out, "", stWarn.Render("Two or more owners and admins: the recommended setup is a step-up for each change set: "+
			"magrathea admin auth step-up-each-change on (S-03)"))
	}
	out = append(out, "", stHeader.Render("Nebula"))
	if !st.GetNebulaRunning() {
		return append(out, stErr.Render("  not reachable: "+st.GetNebulaError()))
	}
	out = append(out, fmt.Sprintf("  running, %s", plural(len(st.GetTunnels()), "tunnel", "tunnels")))
	if len(st.GetTunnels()) > 0 {
		var rows []row
		for _, t := range st.GetTunnels() {
			name := t.GetName()
			if name == "" {
				name = "-"
			}
			under := t.GetUnderlayAddress()
			if under == "" {
				under = "-"
			}
			path := admin.PathText(t) // plan 34: direct or through a relay
			if path == "" {
				path = "-"
			}
			rows = append(rows, row{cells: []string{name, strings.Join(t.GetOverlayAddresses(), " "), under, path}})
		}
		slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.cells[0], b.cells[0]) })
		for _, l := range m.plainTable([]string{"PEER", "OVERLAY", "UNDERLAY", "PATH"}, rows) {
			out = append(out, "  "+l)
		}
	}
	return out
}

func (m *model) policyView() []string {
	p := m.data.policy
	if p == nil {
		return []string{stDim.Render("loading …")}
	}
	out := []string{stDim.Render(fmt.Sprintf("# revision %d", p.GetRevision()))}
	return append(out, strings.Split(strings.TrimRight(p.GetText(), "\n"), "\n")...)
}

// featuresView is the tab Features (release 0.19, plan 33): the versions of the server nodes and of the agents, the
// enabled features of the node gate (the ratchet: they stay enabled), the features that wait, and the device
// features.
func (m *model) featuresView() []string {
	f := m.data.feats
	if f == nil {
		return []string{stDim.Render("loading …")}
	}
	out := []string{stTitle.Render("Versions"), "  " + admin.VersionsText("server nodes", f.GetNodeVersions()),
		"  " + admin.VersionsText("agents", f.GetAgentVersions()), "",
		stTitle.Render("Node features after the base of release 0.15.0"),
		stDim.Render("  A feature opens when all active server nodes report it; then it stays open (the ratchet).")}
	for _, n := range f.GetNodeFeatures() {
		if n.GetEnabled() {
			out = append(out, "  enabled  "+n.GetName())
		} else {
			out = append(out, stWarn.Render("  waits    "+n.GetName()+" (lacking: "+strings.Join(n.GetLackingNodes(), ", ")+")"))
		}
	}
	out = append(out, "", stTitle.Render(fmt.Sprintf("Device features (quota %d %% of %d active devices)",
		f.GetQuotaPercent(), f.GetActiveDevices())))
	if len(f.GetDeviceFeatures()) == 0 {
		out = append(out, "  none in this release")
	}
	for _, d := range f.GetDeviceFeatures() {
		out = append(out, fmt.Sprintf("  %-24s %s, %d devices", d.GetName(), d.GetPhase(), d.GetDevicesWith()))
	}
	return out
}

func (m *model) columns() []string {
	switch m.active {
	case tabDevices:
		return []string{"NAME", "STATE", "IPV4", "CODE", "OWNER", "GROUPS", "SEEN"}
	case tabUsers:
		return []string{"LOGIN", "STATE", "ROLES", "NAME"}
	case tabGroups:
		return []string{"NAME", "MEMBERS", "DESCRIPTION"}
	case tabCerts:
		return []string{"DEVICE", "STATE", "VALID UNTIL", "REMAINING"}
	case tabAudit:
		return []string{"TIME", "ACTION", "ACTOR", "TARGET"}
	case tabChanges:
		return []string{"ID", "RISK", "AUTHOR", "ORIGIN", "OPERATIONS", "EXPIRES", ""}
	}
	return nil
}

// rows are the rows of the active list, after the filter.
func (m *model) rows() []row {
	var rows []row
	now := m.o.Now()
	switch m.active {
	case tabDevices:
		for _, d := range m.data.devices {
			state := stateName(d.GetState())
			if d.GetCustomSettings() {
				state += ", custom settings" // the posture report (plans/24)
			}
			if d.GetUnmanagedLifetimeMs() > 0 {
				state += ", unmanaged" // plans/25
			}
			if d.GetServerNode() {
				state += ", server node" // plan 26
			}
			r := row{item: d, cells: []string{d.GetName(), state, d.GetIp4(), dash(d.GetVerificationCode()),
				d.GetOwner(), dash(strings.Join(d.GetGroups(), ",")), dash(admin.PresenceText(d, now))}, details: protoDetails(d)}
			switch d.GetState() {
			case apiv1.DeviceState_DEVICE_STATE_PENDING, apiv1.DeviceState_DEVICE_STATE_QUARANTINED:
				r.style = &stWarn
			}
			rows = append(rows, r)
		}
	case tabUsers:
		for _, u := range m.data.users {
			rows = append(rows, row{item: u, cells: []string{u.GetLogin(), u.GetState(), dash(strings.Join(u.GetRoles(), ",")),
				u.GetDisplayName()}, details: protoDetails(u)})
		}
	case tabGroups:
		for _, g := range m.data.groups {
			rows = append(rows, row{item: g, cells: []string{g.GetName(), fmt.Sprint(g.GetMemberCount()), g.GetDescription()},
				details: protoDetails(g)})
		}
	case tabCerts:
		devs := slices.Clone(m.data.devices)
		slices.SortStableFunc(devs, func(a, b *apiv1.Device) int {
			return cmpNotAfter(a.GetOperationalNotAfterMs(), b.GetOperationalNotAfterMs())
		})
		for _, d := range devs {
			until, rest := "-", "-"
			var style *lipgloss.Style
			if ms := d.GetOperationalNotAfterMs(); ms > 0 {
				t := time.UnixMilli(ms)
				until, rest = t.Local().Format(time.DateTime), short(t.Sub(now))
				if t.Sub(now) < 24*time.Hour {
					style = &stWarn
				}
			}
			rows = append(rows, row{cells: []string{d.GetName(), stateName(d.GetState()), until, rest},
				details: protoDetails(d), style: style})
		}
	case tabAudit:
		events := slices.Clone(m.data.audit)
		slices.SortStableFunc(events, func(a, b *apiv1.AuditEvent) int { return int(b.GetTimeMs() - a.GetTimeMs()) })
		for _, e := range events {
			r := row{cells: []string{time.UnixMilli(e.GetTimeMs()).Local().Format(time.DateTime), e.GetAction(),
				e.GetActor(), e.GetTarget()}, details: protoDetails(e)}
			if strings.HasPrefix(e.GetAction(), "alert.") {
				r.style = &stErr
			}
			rows = append(rows, r)
		}
	case tabChanges:
		me := m.data.who.GetUserId()
		for _, d := range m.decoded() {
			mark := ""
			if d.WaitsFor(me) {
				mark = "waits for you"
			}
			risk := admin.RiskName(d.GetEffects())
			r := row{item: d, cells: []string{d.CS.GetId(), risk, m.loginOf(d.CS.GetAuthorUserId()), dash(d.CS.GetOrigin()),
				fmt.Sprint(len(d.CS.GetOperations())),
				short(time.UnixMilli(d.CS.GetExpiresMs()).Sub(now)), mark}, details: changeDetails(d, m.loginOf)}
			if st, ok := riskStyle[risk]; ok {
				r.style = &st
			}
			rows = append(rows, r)
		}
	}
	// The cells have text of other parties (an audit event, a name): no control characters (F32 of the review).
	for i := range rows {
		for j, c := range rows[i].cells {
			rows[i].cells[j] = textsafe.Clean(c)
		}
	}
	if f := strings.ToLower(m.filter.Value()); f != "" {
		rows = slices.DeleteFunc(rows, func(r row) bool {
			return !strings.Contains(strings.ToLower(strings.Join(r.cells, " ")), f)
		})
	}
	return rows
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

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// protoDetails shows all fields of a message, one per line.
func protoDetails(msg proto.Message) func() []string {
	return func() []string {
		b, err := protojson.MarshalOptions{Multiline: true, Indent: "  ", EmitUnpopulated: false}.Marshal(msg)
		if err != nil {
			return []string{err.Error()}
		}
		return strings.Split(textsafe.Clean(string(b)), "\n")
	}
}

// changeDetails is the review of a proposal: the effects, the operations and the approvals (as `change show`).
func changeDetails(d *admin.Decoded, login func(string) string) func() []string {
	return func() []string {
		out := []string{stHeader.Render("Change set " + d.CS.GetId()),
			fmt.Sprintf("  author %s, base revision %d, expires %s", login(d.CS.GetAuthorUserId()), d.CS.GetBaseRevision(),
				time.UnixMilli(d.CS.GetExpiresMs()).Local().Format(time.DateTime)),
			""}
		if o := d.CS.GetOrigin(); o != "" {
			out = append(out[:2], append([]string{stWarn.Render(fmt.Sprintf("  from %q (set by the client, not verified)", o))}, out[2:]...)...)
		}
		for i, l := range admin.ReviewLines(d.GetEffects()) {
			if i == 0 {
				l = riskStyle[admin.RiskName(d.GetEffects())].Render(l)
			}
			out = append(out, l)
		}
		out = append(out, "", stHeader.Render("Operations"))
		for _, op := range d.CS.GetOperations() {
			b, _ := protojson.Marshal(op)
			out = append(out, "  "+string(b))
		}
		out = append(out, "", stHeader.Render("Approvals"))
		for _, ap := range d.Approvals {
			out = append(out, fmt.Sprintf("  %s %s at %s", login(ap.GetUserId()),
				strings.ToLower(strings.TrimPrefix(ap.GetDecision().String(), "DECISION_")),
				time.UnixMilli(ap.GetTimeMs()).Local().Format(time.DateTime)))
		}
		return out
	}
}

// table renders a list with a header and the cursor; it scrolls so that the cursor is visible.
func (m *model) table(header []string, rows []row) []string {
	lines := m.plainTable(header, rows)
	h := m.bodyHeight() - 1
	c := m.cursor[m.active]
	off := 0
	if c >= h {
		off = c - h + 1
	}
	out := []string{stHeader.Render("  " + lines[0])}
	for i := off; i < len(rows) && i-off < h; i++ {
		l := "  " + lines[i+1]
		switch {
		case i == c:
			l = stCursor.Render("› " + lines[i+1])
		case rows[i].style != nil:
			l = rows[i].style.Render(l)
		}
		out = append(out, l)
	}
	return out
}

// plainTable aligns the cells in columns (without styles).
func (m *model) plainTable(header []string, rows []row) []string {
	width := make([]int, len(header))
	for i, h := range header {
		width[i] = lipgloss.Width(h)
	}
	for _, r := range rows {
		for i, c := range r.cells {
			width[i] = max(width[i], min(lipgloss.Width(c), 40))
		}
	}
	format := func(cells []string) string {
		var b strings.Builder
		for i, c := range cells {
			if lipgloss.Width(c) > 40 {
				c = string([]rune(c)[:39]) + "…"
			}
			b.WriteString(c)
			if i < len(cells)-1 {
				b.WriteString(strings.Repeat(" ", width[i]-lipgloss.Width(c)+2))
			}
		}
		return strings.TrimRight(b.String(), " ")
	}
	out := []string{format(header)}
	for _, r := range rows {
		out = append(out, format(r.cells))
	}
	return out
}

// loginOf returns the login of a user ID, or the ID if the users are not known.
func (m *model) loginOf(id string) string {
	for _, u := range m.data.users {
		if u.GetId() == id {
			return u.GetLogin()
		}
	}
	return id
}
