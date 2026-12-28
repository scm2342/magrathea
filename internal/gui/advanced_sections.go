package gui

import (
	"fmt"
	"strings"
)

// advancedSection is a section of the page Advanced: its anchor, its title, a summary of its current values (it
// shows also when the section is closed), and whether it is open. A section is open when it needs attention or a
// setting in it is weaker than the default; the other sections are closed (progressive disclosure).
type advancedSection struct {
	ID, Title, Summary string
	Open               bool
}

// attentionItem is an entry of the list "Needs attention" at the top of Advanced, with the anchor of its section.
type attentionItem struct{ ID, Text string }

// advancedSectionIDs are the sections in the order of the page.
var advancedSectionIDs = []struct{ id, title string }{
	{"nodes", "Server nodes"}, {"cluster", "Cluster"}, {"auth", "Authentication"}, {"idps", "Identity providers (OIDC)"},
	{"edge", "The edge"}, {"versions", "Versions and the feature gate"}, {"features", "Device features"},
	{"backup", "Backup"}, {"approvals", "Approvals"}, {"webhook", "Webhook"}, {"idle", "Idle devices and network access"},
	{"new-devices", "New devices"}, {"unmanaged", "Unmanaged devices"},
}

// fillSections sets the sections, their summaries, the list "Needs attention" and the open sections and sub-sections.
func (v *advancedView) fillSections() {
	v.Sections = map[string]*advancedSection{}
	for _, s := range advancedSectionIDs {
		sec := &advancedSection{ID: s.id, Title: s.title}
		v.Sections[s.id] = sec
		v.Contents = append(v.Contents, sec)
	}
	need := func(id, format string, a ...any) {
		v.Attention = append(v.Attention, attentionItem{ID: id, Text: fmt.Sprintf(format, a...)})
	}
	sum := func(id, format string, a ...any) { v.Sections[id].Summary = fmt.Sprintf(format, a...) }

	voters, leader := 0, "-"
	for _, n := range v.Nodes {
		if n.Role == "voter" {
			voters++
		}
		if n.Leader {
			leader = n.Name
		}
		if n.RotateCA != "" {
			need("nodes", "A new CA of the server node %s waits for the offline root", n.Name)
		}
	}
	sum("nodes", "%s (%s), leader %s", plural(len(v.Nodes), "server node", "server nodes"), plural(voters, "voter", "voters"), leader)

	cluster := fmt.Sprintf("voter management %s, target %d, max staleness %s; gateways and exit nodes %s; "+
		"the view of the connected devices %s", v.Management, v.Target, v.Staleness, onOff(v.NodeRouting), onOff(v.Presence))
	if v.Switches {
		cluster += fmt.Sprintf("; agreement %s; entitlements %s", onOff(v.Agreement), onOff(v.Entitlements))
		if !v.Agreement {
			need("cluster", "The agreement of a second node on the configurations is off")
		}
		if !v.Entitlements {
			need("cluster", "The requirement of the entitlements in the signers is off")
		}
	}
	v.Sections["cluster"].Summary = cluster
	if v.Recommend != "" {
		need("cluster", "Recommendation: make %s a voter", v.Recommend)
	}

	var methods []string
	for _, m := range []string{"password", "totp", "recovery", "webauthn"} {
		if v.Methods[m] {
			methods = append(methods, m)
		}
	}
	sum("auth", "methods %s; step-up %s; a step-up for each change set %s", dash(strings.Join(methods, " ")), v.StepUp,
		onOff(v.EachChange))

	if note := v.Older["oidc"]; note != "" {
		sum("idps", "not available")
	} else {
		sum("idps", "%s; a new OIDC device of a user with a role: %s; a password and TOTP for the users of an IdP: %s",
			plural(len(v.Idps), "identity provider", "identity providers"), dash(v.OidcRoleDevice),
			dash(v.OidcLocalCredentials))
		proposed := 0
		for _, m := range v.Memberships {
			if m.GetState() == "proposed" {
				proposed++
			}
		}
		if proposed > 0 {
			need("idps", "%s of IdP groups %s for an approval", plural(proposed, "membership", "memberships"),
				map[bool]string{true: "waits", false: "wait"}[proposed == 1])
			v.OpenGroups = true
		}
		for _, g := range v.IdpGroups {
			if held := len(g.Scim.GetHeld()); held > 0 {
				need("idps", "The SCIM mass brake of %s holds %s", g.Name, plural(held, "deactivation", "deactivations"))
				v.OpenGroups = true
			}
			if len(g.List.GetCandidates()) > 0 {
				v.OpenGroups = true
			}
		}
		v.OpenRoleDevice = v.OidcRoleDevice != "" && v.OidcRoleDevice != "role-waits"
		v.OpenLocalCredentials = v.OidcLocalCredentials == "permitted" || v.IdpUsersWithLocalCredentials > 0
		v.Sections["idps"].Open = v.OpenRoleDevice || v.OpenLocalCredentials
	}

	switch {
	case v.Older["edge"] != "":
		sum("edge", "not available")
	case len(v.Edges) == 0:
		sum("edge", "no edge")
	default:
		var urls []string
		for _, e := range v.Edges {
			urls = append(urls, e.GetPublicUrl())
		}
		sum("edge", "%s", strings.Join(urls, ", "))
	}

	sum("versions", "%s", strings.Join(v.Versions, "; "))

	waiting := 0
	for _, f := range v.FeatureRows {
		if f.Phase == "notice" || f.Phase == "grace" {
			waiting++
			need("features", "The device feature %s is in the phase %s", f.Name, f.Phase)
		}
	}
	if len(v.NodeFeatures) > 0 {
		need("features", "%s %s for server nodes", plural(len(v.NodeFeatures), "function", "functions"),
			map[bool]string{true: "waits", false: "wait"}[len(v.NodeFeatures) == 1])
	}
	sum("features", "quota %d %%, grace period %s; %s, %d in notice or grace", v.Quota, v.Grace,
		plural(len(v.FeatureRows), "device feature", "device features"), waiting)

	recipients := len(strings.Fields(v.Recipients))
	if v.Backups != nil {
		recipients = len(v.Backups.GetRecipients())
	}
	backup := plural(recipients, "recipient", "recipients")
	if recipients == 0 && len(v.Nodes) > 0 {
		need("backup", "The backups have no recipients")
	}
	if b := v.Backups; b != nil {
		backup += fmt.Sprintf("; automatic backups %s, every %s; %s", onOff(b.GetEnabled()), durText(b.GetIntervalMs()),
			plural(len(b.GetTargets()), "target", "targets"))
		if b.GetRecipientsPendingUntilMs() > 0 {
			need("backup", "New recipients of the backups wait")
		}
		for _, t := range b.GetTargets() {
			if t.GetPending() != nil {
				need("backup", "A change of the backup target %s waits", t.GetPending().GetName())
			}
		}
		for _, w := range b.GetWarnings() {
			need("backup", "Backup: %s", w)
		}
		for _, k := range b.GetKeys() {
			if k.GetDue() {
				need("backup", "The holder of the backup key %s must prove the key", k.GetRecipient())
			}
		}
	}
	v.Sections["backup"].Summary = backup

	switch a := v.Approvals; {
	case v.Older["approvals"] != "":
		sum("approvals", "not available")
	case a == nil:
	default:
		sum("approvals", "the requirements of the risk classes low, medium, high and critical")
		if a.GetPending() != nil {
			need("approvals", "A lowering of the approval requirements waits")
			v.OpenApprovalForms = true
		}
		for _, p := range a.GetProblems() {
			need("approvals", "Approvals: %s", p)
		}
	}

	switch w := v.Webhook; {
	case v.Older["webhook"] != "":
		sum("webhook", "not available")
	case w.GetUrl() == "":
		sum("webhook", "no webhook")
	default:
		sum("webhook", "%s; waiting %d, failed %d", w.GetUrl(), w.GetWaiting(), w.GetFailed())
		if w.GetFailed() > 0 {
			need("webhook", "The webhook did not deliver %s", plural(int(w.GetFailed()), "event", "events"))
		}
	}

	sum("idle", "user devices: idle %s, confirmation %s; service devices: idle %s, confirmation %s", v.IdleUser,
		v.ConfirmUser, v.IdleService, v.ConfirmService)
	sum("new-devices", "auto-restricted %s, pending expiry %s, devices of each user %s", v.Restricted, v.PendingExpiry,
		v.DeviceLimit)
	if v.UnmanagedMax == "off" {
		sum("unmanaged", "off; %s", plural(len(v.Unmanaged), "device", "devices"))
	} else {
		sum("unmanaged", "maximum lifetime %s; %s", v.UnmanagedMax, plural(len(v.Unmanaged), "device", "devices"))
	}

	for _, a := range v.Attention {
		v.Sections[a.ID].Open = true
	}
}
