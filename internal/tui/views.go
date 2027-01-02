package tui

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/hint"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// row is one line of a list: its cells, the styles of the cells, the text of its details, the preview box below the
// list, and an optional style of the row.
type row struct {
	item    any // the object of the row, for the actions
	cells   []string
	styles  []*lipgloss.Style // the style of each cell (nil: none); for example the color of the state
	details func() []string
	preview func() []string // the most important fields of the row, below the list
	style   *lipgloss.Style
}

func (m *model) body() []string {
	if m.active == tabDevice {
		return scrolled(m.deviceView(), m.scroll[tabDevice])
	}
	if !m.loggedIn() && m.active != tabSettings { // the settings of this device need no login
		if idp := m.data.who.GetIdpAccount(); idp != "" && (idpOnly(m.data.who) || !m.data.who.GetHasCredentials()) {
			return []string{"Not logged in. Press L to log in with " + idp + "."}
		}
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
		return m.notLoaded()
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
		if (m.active == tabDevices || m.active == tabCerts) && stateCycle[m.state] != "all" { // TUI-22 (plan 67 B14)
			return []string{stDim.Render("No device in the state " + stateCycle[m.state] + " (s: the next state).")}
		}
		return []string{stDim.Render(emptyText[m.active])}
	}
	return m.listView(m.columns(), rows)
}

var emptyText = map[tab]string{
	tabDevices: "No devices.", tabUsers: "No users.", tabGroups: "No groups.", tabCerts: "No devices.",
	tabAudit: "No events in the last 24 hours.", tabChanges: "No proposals.", tabPaths: "No live paths yet.",
	tabMonitor: "No server nodes.", tabDebug: "No device has an open debug session.", tabDocs: "No documents.",
	tabConfig: "No object type has an applied document or a managed scope.", tabSettings: "No settings.",
}

// notLoaded is the body of a view without data: "loading …" while the TUI loads it; after an error, the error and
// the next step.
func (m *model) notLoaded(hints ...string) []string {
	if m.loading || m.loadErr == "" {
		return []string{stDim.Render("loading …")}
	}
	out := wrap("Could not load "+tabNames[m.active]+": "+m.loadErr, max(m.w-2, 20))
	for i := range out {
		out[i] = stErr.Render(out[i])
	}
	for _, h := range hints {
		out = append(out, wrap(h, max(m.w-2, 20))...)
	}
	return append(out, "", stDim.Render("r: try again"))
}

func (m *model) fetchedFor(t tab) bool {
	name := map[tab]string{tabDevices: "devices", tabCerts: "devices", tabUsers: "users", tabGroups: "groups",
		tabPolicy: "policy", tabAudit: "audit", tabChanges: "change sets", tabFeatures: "features",
		tabPaths: "paths", tabMonitor: "monitor", tabDebug: "debug sessions", tabDocs: "documents",
		tabConfig: "configuration", tabSettings: "local settings"}[t]
	return m.data.fetched[name]
}

func scrolled(lines []string, off int) []string {
	if off >= len(lines) {
		off = max(len(lines)-1, 0)
	}
	return lines[off:]
}

// field is a line "Label    value" of a view or a preview box. The value is text of other parties: no control
// characters (F32 of the review).
func field(label, value string) string {
	return stDim.Render(pad(label, 10)) + textsafe.Clean(value)
}

// deviceView is the client view (plans/20): this device, its certificates and the Nebula tunnels.
func (m *model) deviceView() []string {
	st := m.data.status
	if st == nil {
		return m.notLoaded("Is the agent running, and " + hint.AgentUsers + "? " + hint.AgentStatus)
	}
	now := m.o.Now()
	var out []string
	if m.leaveText != "" { // "Forget network" without a node (P-12): the text for an admin
		out = append(out, section("SELF-REVOCATION (magrathea admin device left <text>)"),
			stWarn.Render("  The text stays valid: whoever sends it revokes this device, also later. Keep it private."))
		for t := m.leaveText; t != ""; {
			n := min(len(t), max(m.w-4, 40))
			out = append(out, "  "+t[:n])
			t = t[n:]
		}
		out = append(out, "")
	}
	connection := connectionText(st)
	out = append(out,
		section("THIS DEVICE"),
		"  Connection: "+connection,
		fmt.Sprintf("  Device:     %s (%s)", st.GetDeviceName(), st.GetDeviceId()),
		fmt.Sprintf("  Network:    %s", st.GetNetworkName()),
		fmt.Sprintf("  State:      %s", st.GetDeviceState()),
		"  Settings:   "+map[bool]string{true: "custom (the advanced mode or your values; magrathea settings)",
			false: "as the admin set them"}[st.GetCustomSettings()],
	)
	if n := labels.StateNotice(st.GetDeviceState(), st.GetVerificationCode()); n != "" { // plan 67 B11
		for _, l := range wrap(n, max(m.w-4, 20)) {
			out = append(out, stWarn.Render("  "+l))
		}
	}
	if a := devclient.AccessOf(st, now.Local(), m.data.who.GetLogin()); a.Text != "" { // plan 68 §4.5
		t := a.Text
		if a.Login && canLogin(m.data.who) {
			t += " (L: log in)"
		}
		style := stWarn
		if a.State == devclient.AccessInfo {
			style = stDim
		}
		for i, w := range wrap("Access:     "+t, max(m.w-4, 20)) {
			if i > 0 {
				w = "            " + w
			}
			out = append(out, style.Render("  "+w))
		}
	}
	for _, l := range append(append(append(devclient.RestrictionNotices(st, m.o.Now().Local()), // plan 79 §4.10
		devfeature.Notices(st.GetUpdates(), st.GetUpdateRefused())...), devclient.DocumentNotices(st, m.o.Now())...), append(append(devclient.DebugNotices(st, m.o.Now()),
		devclient.ReportReadNotices(st, m.o.Now())...), append(devclient.ServiceNotices(st),
		devclient.OverlapNotices(st)...)...)...) { // plan 47, plan 61 §8, plan 65 §4; q534, q535
		if slices.Contains(m.tabs(), tabDocs) { // TUI-03: the view of the TUI, not the command of the terminal
			l = strings.ReplaceAll(l, "(magrathea consent list)", "(view Documents, key A)")
		}
		for _, w := range wrap(l, max(m.w-4, 20)) { // plan 67 B12 (TUI-03): the next step at the end stays visible
			out = append(out, stWarn.Render("  "+w))
		}
	}
	out = append(out, "", section("CERTIFICATES"))
	if len(st.GetCertificates()) == 0 {
		out = append(out, "  none")
	}
	for _, c := range st.GetCertificates() {
		until := time.UnixMilli(c.GetNotAfterMs())
		line := fmt.Sprintf("  %-12s %-28s valid until %s (%s)", c.GetKind(), strings.Join(c.GetAddresses(), " "),
			until.Local().Format(time.DateTime), short(until.Sub(now)))
		if c.GetInUse() {
			line += "  " + stOK.Render("in use")
		}
		out = append(out, line)
	}
	if d := st.GetDns(); d != nil {
		out = append(out, "", section("DNS"))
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
				out = append(out, "  "+stOK.Render("✓")+" "+d.GetResolvedDetail())
			} else {
				out = append(out, stWarn.Render("  not used: "+d.GetResolvedDetail()))
			}
		}
	}
	if e := st.GetExit(); e != nil && (e.GetMode() != "off" || len(e.GetExitNodes()) > 0) {
		out = append(out, "", section("EXIT NODE"))
		active := e.GetActive()
		if active == "" {
			active = "none: " + e.GetReason()
		} else if e.GetFallBack() {
			active += "  " + stWarn.Render(gateway.FallBackText)
		}
		sel := e.GetSelection()
		if sel == "" {
			sel = "default"
		}
		out = append(out, "  in use:   "+active,
			fmt.Sprintf("  offered:  %s (mode %s, selection %s)", strings.Join(e.GetExitNodes(), ", "), e.GetMode(), sel))
		switch k := gateway.KillSwitchText(e.GetKillSwitch(), e.GetFirewallMode()); {
		case k == "":
		case e.GetFirewallMode() == gateway.ModeOff: // S-266: Magrathea does not enforce it
			out = append(out, stWarn.Render("  "+k))
		default:
			out = append(out, "  "+k+": no traffic outside the tunnel")
		}
	}
	if dbg := m.data.debug; dbg != nil {
		out = append(out, "", section("DEBUG MODE"))
		switch {
		case dbg.GetAdminUntilMs() > now.UnixMilli() && dbg.GetUntilMs() == 0: // plan 47 §6.1, plan 65 §5
			until := "until " + devclient.DebugEnd(dbg.GetAdminUntilMs())
			if dbg.GetAdminUntilMs() == math.MaxInt64 {
				until = "without an end"
			}
			end := "  D or magrathea debug off ends it"
			if dbg.GetGrant().GetLimits().GetNoUserEnd() {
				end = "  only the withdrawal ends it: magrathea debug grant withdraw"
			}
			out = append(out, stWarn.Render("  on "+until+": the admin "+textsafe.Clean(dbg.GetAdmin())+
				" started it under the debug grant"), end)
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
	out = append(out, "", section("NEBULA", connection))
	if st.GetNebulaRunning() && len(st.GetTunnels()) > 0 {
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
			var pst *lipgloss.Style
			switch t.GetPath() {
			case "direct":
				path, pst = "━━ "+path, &stOK
			case "relay":
				path, pst = "╌╌ "+path, &stWarn
			case "none":
				path, pst = "·· "+path, &stDim
			default:
				path = "-"
			}
			rows = append(rows, row{cells: []string{name, strings.Join(t.GetOverlayAddresses(), " "), under, path},
				styles: []*lipgloss.Style{nil, nil, nil, pst}})
		}
		slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.cells[0], b.cells[0]) })
		out = append(out, "")
		for _, l := range tableLines([]string{"PEER", "OVERLAY", "UNDERLAY", "PATH"}, rows, -1, 0, len(rows)) {
			out = append(out, "  "+l)
		}
		if direct, relay, none := admin.PathCounts(st.GetTunnels()); direct+relay+none > 0 {
			out = append(out, "", stDim.Render("  ━━ direct   ╌╌ through a relay   ·· no path yet"))
		}
	}
	// Plan 65 step a: the tunnels that this device started, the newest first (the lines of status -peers).
	if cs := st.GetConnects(); len(cs) > 0 {
		out = append(out, "", section("NEW TUNNELS", "the time until each tunnel carried traffic"))
		for _, c := range cs[:min(len(cs), 20)] {
			out = append(out, "  "+devclient.ConnectLine(c))
		}
	}
	// The recommendations are in one box at the end, not between the sections.
	var recs []string
	if w := m.data.who; w.GetRecommendPasskeyStepUp() && isAdmin(w.GetRoles()) {
		recs = append(recs, "Each owner and admin has a passkey. Critical changes can need a step-up with a passkey: "+
			"magrathea admin auth step-up-critical webauthn")
	}
	if w := m.data.who; w.GetRecommendEachChange() && isAdmin(w.GetRoles()) {
		recs = append(recs, "This network has two or more owners and admins. The recommended setup is a step-up for "+
			"each change set: magrathea admin auth step-up-each-change on")
	}
	if n := admin.DeviceLimitNotice(m.data.who); n != "" { // plan 70 §10a
		recs = append(recs, n)
	}
	if len(recs) > 0 {
		var lines []string
		for i, r := range recs {
			if i > 0 {
				lines = append(lines, "")
			}
			for _, l := range wrap(r, max(m.w-8, 20)) {
				lines = append(lines, stWarn.Render(l))
			}
		}
		out = append(out, "")
		for _, l := range box("Recommendation", lines, m.w-4) {
			out = append(out, "  "+l)
		}
	}
	return out
}

// connectionText is the state of the connection of this device: disconnected, Nebula not reachable, or running with
// the number of tunnels and their paths.
func connectionText(st *localv1.GetStatusResponse) string {
	switch {
	case st.GetDisconnectedMs() > 0: // release 0.33 (ADR-0066)
		// The TUI names its key, not the command.
		return stWarn.Render("○ "+strings.TrimSuffix(admin.ConnectionText(st), " (magrathea connect)")) + " (C: connect)"
	case !st.GetNebulaRunning():
		return stErr.Render("✗ not reachable: " + st.GetNebulaError())
	}
	summary := "running, " + plural(len(st.GetTunnels()), "tunnel", "tunnels")
	if len(st.GetTunnels()) > 0 {
		direct, relay, none := admin.PathCounts(st.GetTunnels())
		for _, c := range []struct {
			n    int
			text string
		}{{direct, "direct"}, {relay, "via a relay"}, {none, "no path yet"}} {
			if c.n > 0 {
				summary += fmt.Sprintf(" · %d %s", c.n, c.text)
			}
		}
	}
	return stOK.Render("●") + " " + summary
}

func isAdmin(roles []string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return r == "owner" || r == "admin" })
}

func (m *model) policyView() []string {
	p := m.data.policy
	if p == nil {
		return m.notLoaded()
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
		return m.notLoaded()
	}
	out := []string{section("VERSIONS"), "  " + admin.VersionsText("server nodes", f.GetNodeVersions()),
		"  " + admin.VersionsText("agents", f.GetAgentVersions()), "",
		section("NODE FEATURES", stDim.Render("after the base of release 0.15.0")),
		stDim.Render("  A feature opens when all active server nodes report it; then it stays open (the ratchet).")}
	for _, n := range f.GetNodeFeatures() {
		if n.GetEnabled() {
			out = append(out, "  "+stOK.Render("enabled")+"  "+n.GetName())
		} else {
			out = append(out, stWarn.Render("  waits    "+n.GetName()+" (lacking: "+strings.Join(n.GetLackingNodes(), ", ")+")"))
		}
	}
	out = append(out, "", section("DEVICE FEATURES", stDim.Render(fmt.Sprintf("quota %d %% of %d active devices",
		f.GetQuotaPercent(), f.GetActiveDevices()))))
	if len(f.GetDeviceFeatures()) == 0 {
		out = append(out, "  none in this release")
	}
	for _, d := range f.GetDeviceFeatures() {
		out = append(out, fmt.Sprintf("  %-24s %s, %d devices", d.GetName(), d.GetPhase(), d.GetDevicesWith()))
	}
	// The automatic backups (plan 44 §3.10): the status and the notice of a change that waits; the changes are in the
	// CLI (magrathea admin backup) and in the web GUI.
	if b := m.data.backups; b != nil {
		out = append(out, "", section("BACKUPS", stDim.Render("magrathea admin backup")))
		for _, l := range admin.BackupLines(b, m.o.Now()) {
			switch {
			case strings.Contains(l, "NOTICE"), strings.Contains(l, "Warning"):
				out = append(out, stWarn.Render("  "+l))
			default:
				out = append(out, "  "+l)
			}
		}
	}
	// The approval requirements (plan 50): the table and the notice of a lowering that waits; the changes are in the
	// CLI (magrathea admin approval) and in the web GUI.
	if a := m.data.approvals; a != nil {
		out = append(out, "", section("APPROVALS", stDim.Render("magrathea admin approval")))
		for _, l := range admin.ApprovalLines(a, m.o.Now()) {
			switch {
			case strings.Contains(l, "LOWERING"), strings.Contains(l, "Warning"):
				out = append(out, stWarn.Render("  "+l))
			default:
				out = append(out, "  "+l)
			}
		}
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
		return []string{"ID", "RISK", "AUTHOR", "ORIGIN", "OPS", "EXPIRES", "STATE"}
	case tabPaths:
		return []string{"FROM", "TO", "PATH", "SOURCE", "AGE"}
	}
	return screenColumns[m.active]
}

// stateCycle are the values of the state filter of Devices and Certificates (the key s; release 0.27). The first is
// the default: all but the revoked devices.
var stateCycle = []string{"current", "waiting", "revoked", "service", "all"}

// devices are the devices of the state filter.
func (m *model) devices() []*apiv1.Device {
	var out []*apiv1.Device
	for _, d := range m.data.devices {
		if admin.MatchDeviceState(d, stateCycle[m.state]) {
			out = append(out, d)
		}
	}
	return out
}

// hiddenDevices is the number of devices that the state filter hides.
func (m *model) hiddenDevices() int { return len(m.data.devices) - len(m.devices()) }

// rowsKey is what the rows depend on besides the data: gen counts the messages and the merges of data.
type rowsKey struct {
	gen    uint64
	active tab
	state  int
	filter string
}

// rows are the rows of the active list, after the filter. A frame asks for them several times (the body, the
// footer, the status line and the key); they are made once for each message (R8, TUI-22: 2000 devices).
func (m *model) rows() []row {
	k := rowsKey{m.gen, m.active, m.state, m.filter.Value()} // not the time: the ages of one message are equal
	if m.rowsOK && m.rowsKey == k {
		return m.rowsMemo
	}
	m.rowsMemo, m.rowsKey, m.rowsOK = m.buildRows(), k, true
	m.rowsBuilt++
	return m.rowsMemo
}

// buildRows makes the rows of the active list.
func (m *model) buildRows() []row {
	var rows []row
	now := m.o.Now()
	switch m.active {
	case tabDevices:
		for _, d := range m.devices() {
			state := labels.State(d.GetState())
			if d.GetCustomSettings() {
				state += ", custom settings" // the posture report (plans/24)
			}
			if d.GetUnmanagedLifetimeMs() > 0 {
				state += ", unmanaged" // plans/25
			}
			if d.GetServerNode() {
				state += ", server node" // plan 26
			}
			if t := admin.K8sServiceText(d); t != "" {
				state += ", " + t // release 0.47 (plan 56): the kind service
			}
			if t := admin.WorkloadInstanceText(d); t != "" {
				state += ", " + t // plan 73
			}
			if t := admin.K8sIdentityText(d.GetK8SIdentity(), d.GetK8SIdentityWaits()); t != "" && t != "off" {
				state += ", identity " + t // plan 66 §4: the identity of the caller for the backend
			}
			if t := admin.IdleText(d, now); t != "" { // release 0.28 (plan 35): "idle" or "confirmation due"; the details
				state += ", " + strings.TrimSpace(strings.SplitN(strings.SplitN(t, ":", 2)[0], " on ", 2)[0])
			}
			seen := admin.PresenceText(d, now)
			var seenSt, codeSt *lipgloss.Style
			if len(d.GetSeenVia()) > 0 {
				seenSt = &stOK
			}
			if d.GetVerificationCode() != "" {
				codeSt = &stBadge
			}
			r := row{item: d, cells: []string{d.GetName(), state, d.GetIp4(), dash(d.GetVerificationCode()),
				d.GetOwner(), dash(strings.Join(d.GetGroups(), ",")), dash(seen)},
				styles:  []*lipgloss.Style{nil, stateStyle(state), nil, codeSt, nil, nil, seenSt},
				details: protoDetails(d), preview: m.devicePreview(d)}
			rows = append(rows, r)
		}
		// Plan 61 §10: the identities of the services of devices, after the devices; no actions of a device.
		ids, _ := admin.ServiceIdentitiesOf(m.data.services, m.data.svcErr, stateCycle[m.state])
		for _, i := range ids {
			st := i.StateText()
			rows = append(rows, row{item: i, cells: []string{i.Name, st, dash(i.IP4), "-", i.Host,
				dash(strings.Join(i.Groups, ",")), "-"}, styles: []*lipgloss.Style{nil, stateStyle(i.State)},
				details: func() []string {
					return []string{"Identity:  " + i.Name, "Service:   " + i.Service, "Host:      " + i.Host,
						"State:     " + st, "IPv4:      " + dash(i.IP4), "IPv6:      " + dash(i.IP6),
						"Groups:    " + dash(strings.Join(i.Groups, ", "))}
				}})
		}
	case tabUsers:
		for _, u := range m.data.users {
			rows = append(rows, row{item: u, cells: []string{u.GetLogin(), u.GetState(), dash(admin.RolesText(u, ",")),
				u.GetDisplayName()}, styles: []*lipgloss.Style{nil, stateStyle(u.GetState())},
				details: protoDetails(u), preview: userPreview(u)})
		}
	case tabGroups:
		for _, g := range m.data.groups {
			rows = append(rows, row{item: g, cells: []string{g.GetName(), fmt.Sprint(g.GetMemberCount()), g.GetDescription()},
				details: protoDetails(g), preview: groupPreview(g)})
		}
	case tabCerts:
		devs := m.devices()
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
			state := labels.State(d.GetState())
			rows = append(rows, row{item: d, cells: []string{d.GetName(), state, until, rest},
				styles:  []*lipgloss.Style{nil, stateStyle(state), nil, style},
				details: protoDetails(d), preview: m.devicePreview(d)})
		}
	case tabAudit:
		events := slices.Clone(m.data.audit)
		slices.SortStableFunc(events, func(a, b *apiv1.AuditEvent) int { return int(b.GetTimeMs() - a.GetTimeMs()) })
		for _, e := range events {
			r := row{cells: []string{time.UnixMilli(e.GetTimeMs()).Local().Format(time.DateTime), e.GetAction(),
				e.GetActor(), e.GetTarget()}, details: protoDetails(e), preview: m.auditPreview(e)}
			if strings.HasPrefix(e.GetAction(), "alert.") {
				r.style = &stErr
			}
			rows = append(rows, r)
		}
	case tabChanges:
		me := m.data.who.GetUserId()
		for _, d := range m.decoded() {
			mark, markSt := "you decided", &stDim
			switch {
			case d.WaitsFor(me):
				mark, markSt = "waits for you", &stBadge
			case d.CS.GetAuthorUserId() == me:
				mark = "your proposal"
			}
			risk := admin.RiskName(d.GetEffects())
			var riskSt *lipgloss.Style
			if st, ok := riskStyle[risk]; ok {
				riskSt = &st
			}
			r := row{item: d, cells: []string{d.CS.GetId(), riskText(risk), textsafe.Clean(admin.AuthorText(d.CS, m.loginOf, nil)),
				dash(d.CS.GetOrigin()), fmt.Sprint(len(d.CS.GetOperations())),
				short(time.UnixMilli(d.CS.GetExpiresMs()).Sub(now)), mark},
				styles:  []*lipgloss.Style{nil, riskSt, nil, nil, nil, nil, markSt},
				details: m.changeDetails(d), preview: m.changePreview(d)}
			rows = append(rows, r)
		}
	case tabPaths: // the same rows as admin paths; the stale paths dim, the reports of the devices marked
		for _, p := range m.data.paths.GetPaths() {
			path, pathSt := "direct", &stOK
			if p.GetKind() == "relay" {
				path, pathSt = "via "+p.GetRelay(), &stWarn
				if p.GetShouldBeDirect() { // release 0.28 (plan 36)
					path, pathSt = "via "+p.GetRelay()+" (should be direct)", &stErr
				}
			}
			src := "node " + p.GetReporter()
			if p.GetSource() == "device" {
				src = "device, not verified"
			}
			age := short(max(now.Sub(time.UnixMilli(p.GetSeenMs())), 0))
			r := row{item: p, cells: []string{p.GetFrom(), p.GetTo(), path, src, age},
				styles: []*lipgloss.Style{nil, nil, pathSt}, details: protoDetails(p)}
			if p.GetStale() {
				r.cells[4] += ", stale"
				r.style, r.styles = &stDim, nil
			}
			rows = append(rows, r)
		}
	}
	if isScreen(m.active) {
		rows = m.screenRows()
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

// devicePreview shows the most important fields of a device (or a server node), the verification code of a pending
// device, and the keys of the actions.
func (m *model) devicePreview(d *apiv1.Device) func() []string {
	return func() []string {
		now := m.o.Now()
		state := labels.State(d.GetState())
		if d.GetServerNode() {
			state += " · server node"
		}
		if d.GetCustomSettings() {
			state += " · custom settings"
		}
		if ms := d.GetUnmanagedLifetimeMs(); ms > 0 {
			state += " · unmanaged (no agent; certificates for " + short(time.Duration(ms)*time.Millisecond) + ")"
		}
		if ms := d.GetRestrictedUntilMs(); ms > 0 {
			state += " · auto-restricted until " + time.UnixMilli(ms).Local().Format(time.DateTime) + " (a: promote)"
		}
		if d.GetOidcUnconfirmed() {
			state += " · OIDC device, not confirmed: the roles of its user have no effect (: admin device confirm-oidc " +
				d.GetName() + ")" // TUI-17 (plan 67 B11): the next step
		}
		if d.GetState() == apiv1.DeviceState_DEVICE_STATE_REQUESTED {
			state += " · an access request (: admin access approve, or : admin access deny)"
		}
		out := []string{field("State", state)}
		if d.GetOwner() != "" {
			out = append(out, field("Owner", d.GetOwner()))
		}
		addr := strings.TrimSpace(d.GetIp4() + "  " + d.GetIp6())
		if addr != "" {
			out = append(out, field("Address", addr))
		}
		groups := dash(strings.Join(d.GetGroups(), ", "))
		if len(d.GetDeviceGroups()) > 0 {
			groups += " (of the device itself: " + strings.Join(d.GetDeviceGroups(), ", ") + ")"
		}
		out = append(out, field("Groups", groups))
		if v := d.GetAgentVersion(); v != "" {
			out = append(out, field("Agent", v))
		}
		if k := d.GetKeyProtection(); k != "" || d.GetAgentVersion() != "" { // ADR-0062, S-66
			out = append(out, field("Keys", keyProtectionText(k)))
		}
		if v := d.GetAndroidVpn(); v != nil { // release 0.35 (plan 28): the kill switch of Android
			out = append(out, field("Kill switch", admin.KillSwitchDetail(v)))
		}
		if f := admin.HostFirewallText(d); f != "" { // release 0.41 (plan 54): a gateway or an exit node
			out = append(out, field("Firewall", f+" (reported by the device)"))
		}
		if o := admin.RouteOverlapText(d.GetRouteOverlaps()); o != "" { // questions 534, 535
			out = append(out, field("Routes", o+" (reported by the device)"))
		}
		if t := admin.RestrictionText(d); t != "" { // plan 79 §4.10: the causes, then the texts of the gatekeepers
			out = append(out, field("Restricted", t))
			for _, r := range d.GetRestrictions() {
				if r.GetText() != "" {
					out = append(out, field("Message", textsafe.Clean(r.GetGatekeeper())+", not verified: "+
						textsafe.Clean(r.GetText())))
				}
			}
		}
		seen := admin.PresenceText(d, now)
		if seen == "" {
			seen = "not seen"
		}
		out = append(out, field("Seen", seen))
		if t := admin.IdleText(d, now); t != "" { // release 0.28 (plan 35)
			if strings.HasPrefix(d.GetOwner(), "profile:") {
				t += " (c: confirm)"
			}
			out = append(out, field("Limits", t))
		}
		if ms := d.GetOperationalNotAfterMs(); ms > 0 {
			t := time.UnixMilli(ms)
			out = append(out, field("Cert", "valid until "+t.Local().Format(time.DateTime)+" ("+short(t.Sub(now))+")"))
		}
		var keys []chip
		switch st := d.GetState(); {
		case d.GetServerNode():
			keys = []chip{{"m", "groups"}, {"o", "strict outbound"}}
		case st == apiv1.DeviceState_DEVICE_STATE_PENDING || st == apiv1.DeviceState_DEVICE_STATE_QUARANTINED:
			if c := d.GetVerificationCode(); c != "" {
				out = append(out, "", "Compare the verification code with the code on the device:   "+
					stBadge.Render(textsafe.Clean(c)))
				for _, l := range wrap("Ask the owner for the code on the screen (magrathea status). Approve only when the "+
					"two codes are equal.", max(m.w-8, 20)) {
					out = append(out, stDim.Render(l))
				}
			}
			keys = []chip{{"a", "approve (review, then step-up)"}, {"x", "reject (revokes; no rollback)"}}
		case st != apiv1.DeviceState_DEVICE_STATE_REVOKED:
			keys = []chip{{"R", "revoke"}, {"n", "rename"}}
		}
		if m.active == tabDevices && len(keys) > 0 {
			out = append(out, "", chipText(keys))
		}
		return out
	}
}

func userPreview(u *apiv1.User) func() []string {
	return func() []string {
		out := []string{field("Login", u.GetLogin()), field("Name", dash(u.GetDisplayName())),
			field("State", u.GetState()), field("Roles", dash(admin.RolesText(u, ", ")))}
		if u.GetIdp() != "" {
			idp := u.GetIdp() + " (" + u.GetIdpKey() + ")"
			if u.GetIdpLapse() != "" {
				idp += " · lapse: " + u.GetIdpLapse()
			}
			out = append(out, field("IdP", idp))
		}
		if l := admin.EffectiveLimitsText(u); l != "" { // plan 68 §5 (USE-14)
			out = append(out, field("Limits", l))
		}
		if d := admin.UserDevicesText(u); d != "" { // plan 70 §10a
			out = append(out, field("Devices", d))
		}
		return append(out, "", chipText([]chip{{"d", "disable"}, {"e", "enable"}, {"R", "remove"}}))
	}
}

func groupPreview(g *apiv1.Group) func() []string {
	return func() []string {
		out := []string{field("Name", g.GetName()), field("About", dash(g.GetDescription())),
			field("Users", dash(strings.Join(g.GetUsers(), ", "))), field("Devices", dash(strings.Join(g.GetDevices(), ", ")))}
		if len(g.GetNodes()) > 0 {
			out = append(out, field("Nodes", strings.Join(g.GetNodes(), ", ")))
		}
		if g.GetIdp() != "" {
			idp := g.GetIdp() + " = " + g.GetIdpValue()
			if g.GetIdpApprove() {
				idp += " · each membership is a proposal"
			}
			out = append(out, field("IdP", idp))
		}
		if l := admin.GroupLimitsText(g); l != "" { // plan 68 §4.1
			out = append(out, field("Limits", l))
		}
		return append(out, "", chipText([]chip{{"u", "users"}, {"c", "limits"}}))
	}
}

func (m *model) auditPreview(e *apiv1.AuditEvent) func() []string {
	return func() []string {
		out := []string{field("Time", time.UnixMilli(e.GetTimeMs()).Local().Format(time.DateTime)),
			field("Action", e.GetAction()), field("Actor", e.GetActor()), field("Target", dash(e.GetTarget())),
			field("Node", dash(e.GetNodeId()))}
		if d := e.GetDetailsJson(); d != "" {
			for i, l := range wrap(textsafe.Clean(d), max(m.w-20, 20)) {
				label := ""
				if i == 0 {
					label = "Details"
				}
				out = append(out, field(label, l))
			}
		}
		return out
	}
}

// changePreview is the short review of a proposal: the risk, the effects, the new configuration, the warnings and the
// approvals. Enter shows the full review.
func (m *model) changePreview(d *admin.Decoded) func() []string {
	return func() []string {
		out := append(riskLines(d.GetEffects(), m.w-8), "")
		out = append(out, effectSections(d.GetEffects(), m.w-10)...)
		return append(out, "", section("APPROVALS", approvalsShort(d, m.loginOf)))
	}
}

// changeDetails is the full review of a proposal (as `change show`): the effects, the operations and the approvals.
func (m *model) changeDetails(d *admin.Decoded) func() []string {
	return func() []string {
		out := []string{stTitle.Render("Change set " + d.CS.GetId())}
		out = append(out, riskLines(d.GetEffects(), m.w-2)...)
		out = append(out, changeMeta(d, m.loginOf, m.o.Now())...)
		out = append(out, stDim.Render(strings.Repeat("─", max(m.w-2, 10))))
		out = append(out, effectSections(d.GetEffects(), m.w-4)...)
		out = append(out, "")
		out = append(out, operationLines(d, m.w-4, m.names())...)
		out = append(out, "")
		return append(out, approvalLines(d, m.loginOf)...)
	}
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
			return []string{errText(err)}
		}
		// Clean each line: Clean escapes a line break too (the details were one line before 0.26).
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			lines[i] = textsafe.Clean(l)
		}
		return lines
	}
}

// listView is a list with the preview box of the selected row below it. The box gets the lines that the list does
// not need, and at most so many that 5 rows of the list stay visible; a small terminal shows no box.
func (m *model) listView(header []string, rows []row) []string {
	h := m.bodyHeight()
	c := min(m.cursor[m.active], len(rows)-1)
	var pv []string
	if c >= 0 && rows[c].preview != nil {
		lines := rows[c].preview()
		room := h - min(len(rows)+1, 6) - 3 // the table, a blank line and the frame
		if room >= 3 {
			if len(lines) > room {
				lines = append(lines[:room-1], stDim.Render("… enter: more"))
			}
			hint := "details (enter: all fields)"
			if m.active == tabChanges {
				hint = "preview (enter: the full review)"
			}
			pv = []string{""}
			for _, l := range box(rows[c].cells[0]+" · "+hint, lines, m.w-4) {
				pv = append(pv, "  "+l)
			}
		}
	}
	return append(m.table(header, rows, h-len(pv)), pv...)
}

// table renders a list with a header and the cursor in h lines; it scrolls so that the cursor is visible.
func (m *model) table(header []string, rows []row, h int) []string {
	n := max(h-1, 1)
	c := m.cursor[m.active]
	off := 0
	if c >= n {
		off = c - n + 1
	}
	return tableLines(header, rows, c, off, n)
}

// tableLines is the one table style of the TUI: a dim header row, a cursor row with "›" and a background, and the
// styles of the cells. It aligns the cells in columns (at most 40 characters each) and shows n rows from off.
func tableLines(header []string, rows []row, cursor, off, n int) []string {
	width := make([]int, len(header))
	for i, h := range header {
		width[i] = lipgloss.Width(h)
	}
	for _, r := range rows {
		for i, c := range r.cells {
			width[i] = max(width[i], min(lipgloss.Width(c), 40))
		}
	}
	format := func(prefix string, cells []string, styles []*lipgloss.Style, base *lipgloss.Style, fill bool) string {
		render := func(s string, st *lipgloss.Style) string {
			if st == nil {
				return s
			}
			return st.Render(s)
		}
		var b strings.Builder
		b.WriteString(render(prefix, base))
		for i, c := range cells {
			if lipgloss.Width(c) > 40 {
				c = string([]rune(c)[:39]) + "…"
			}
			st := base
			if i < len(styles) && styles[i] != nil {
				s := *styles[i]
				if base != nil {
					s = s.Inherit(*base)
				}
				st = &s
			}
			b.WriteString(render(c, st))
			if i < len(cells)-1 || fill {
				sp := max(width[i]-lipgloss.Width(c)+2, 0)
				b.WriteString(render(strings.Repeat(" ", sp), base))
			}
		}
		return b.String()
	}
	out := []string{format("  ", header, nil, &stDim, false)}
	for i := off; i < len(rows) && i-off < n; i++ {
		r := rows[i]
		if i == cursor {
			out = append(out, format("› ", r.cells, r.styles, &stCursor, true))
			continue
		}
		out = append(out, format("  ", r.cells, r.styles, r.style, false))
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

// keyProtectionText describes the protection of the keys of a device (ADR-0062).
func keyProtectionText(k string) string {
	switch k {
	case "tpm":
		return "encrypted, sealed with the TPM"
	case "host":
		return "encrypted with the host key of systemd (no TPM)"
	case "none":
		return "plain files"
	case "keystore":
		return "in the Android Keystore"
	case "keychain":
		return "encrypted with a key in the system keychain of macOS (not bound to the hardware)"
	case "dpapi":
		return "encrypted with a key of DPAPI of Windows (the machine scope; not bound to the hardware)"
	case "":
		return "not reported (an agent before release 0.31)"
	}
	return k
}
