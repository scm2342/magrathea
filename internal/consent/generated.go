package consent

// The documents that Magrathea writes (release 0.40, plan 47 §5.2, §5.3): the privacy notice from the settings of
// the network, and the notice before the full tunnel from the exit offers with the mode required. The same facts give
// the same text; a new text of a generator is a new generator version (behind its own feature of the gate).

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	// TypePrivacy, TypeExitNotice and TypeGuest are the types of release 0.40 (plan 47 §5.2 to §5.4).
	TypePrivacy    = "privacy"
	TypeExitNotice = "exit-notice"
	TypeGuest      = "guest"
	// PrivacyGenerator and ExitNoticeGenerator are the versions of the generators of this release. The privacy
	// notice of the version 2 also names the identity of the caller (S-525, SR-2026-12-25).
	PrivacyGenerator    = 2
	ExitNoticeGenerator = 1
	// MaxOwnText limits the own text of the admin before a generated text.
	MaxOwnText = 8 << 10
)

// PrivacyFacts are the settings of the network that the privacy notice names.
type PrivacyFacts struct {
	Presence         bool
	PathReports      bool
	PathHistoryMs    int64
	AuditRetentionMs int64
	DebugAllowed     bool
	DebugGrant       bool
	Webhook          bool
	WebhookEvents    []string // empty: all kinds
	Backups          bool
	BackupTargets    int
	Idps             int
	Scim             bool
	ExitOffers       int
	Telemetry        bool
	// The identity of the caller (generator version 2): the services of an admin with the option, the offers with
	// it, and the namespace entries of Kubernetes clusters with identity=.
	IdentityServices   int
	IdentityOffers     int
	IdentityNamespaces int
	// IdentityClasses: the workload classes with the option identity (S-627); a line of its own, so that the text of
	// the other parts stays.
	IdentityClasses int
	// The gatekeepers that are not revoked, and the ones with the right presence (plan 79 §4.9). Only after the gate
	// gatekeeper/verdicts (all server nodes have this generator); without a gatekeeper the text does not change.
	Gatekeepers, GatekeeperPresence int
}

// PrivacyText is the privacy notice of the facts (the current generator version). Each part names its setting and
// value.
func PrivacyText(f PrivacyFacts) string { return PrivacyTextVersion(f, PrivacyGenerator) }

// PrivacyTextVersion is the privacy notice of the facts in the generator version gen. The version 1 does not name the
// identity of the caller; without the identity, the two versions give the same text.
func PrivacyTextVersion(f PrivacyFacts, gen uint32) string {
	var b strings.Builder
	line := func(text, setting string) { fmt.Fprintf(&b, "- %s (setting: %s)\n", text, setting) }
	b.WriteString("What this network records about you and your devices:\n")
	line("The network records your user, your devices, their names, their keys, their addresses in the network and "+
		"their certificates. The admins see them.", "always")
	line("Each device reports its platform, the version of Magrathea and some settings of the device (the posture). "+
		"The admins see the last report.", "always")
	if f.Presence {
		line("The network records the time when your devices were last seen. The admins see it.", "presence, on")
	} else {
		line("The network does not record when your devices were last seen.", "presence, off")
	}
	if f.PathReports {
		hist := "only the current paths"
		if f.PathHistoryMs > 0 {
			hist = "a history of " + Words(time.Duration(f.PathHistoryMs)*time.Millisecond)
		}
		line("Your devices report the paths of their tunnels (to which hosts, direct or through a relay), without the "+
			"addresses of the internet; the network keeps "+hist+". The admins see them.", "path reports, on")
	} else {
		line("Your devices do not report the paths of their tunnels.", "path reports, off")
	}
	line(fmt.Sprintf("The audit log records the changes, the logins and the actions of the users, and keeps them for %s.",
		Words(time.Duration(f.AuditRetentionMs)*time.Millisecond)), "audit retention")
	switch {
	case !f.DebugAllowed:
		line("No debug sessions: nobody reads the diagnostic data of your devices.", "debug, off")
	case f.DebugGrant:
		line("A user with the role debugger can read the diagnostic data of a device in a debug session that you start, "+
			"or that an admin starts under the debug grant that you accepted on that device.", "debug, on; a debug grant")
	default:
		line("A user with the role debugger can read the diagnostic data of a device only in a debug session that you "+
			"start.", "debug, on")
	}
	if f.Webhook {
		kinds := "all kinds of events"
		if len(f.WebhookEvents) > 0 {
			kinds = "the events " + strings.Join(slices.Sorted(slices.Values(f.WebhookEvents)), ", ")
		}
		line("The network sends "+kinds+" to an outside receiver of the organization, with the names of the users "+
			"and devices, without secrets.", "webhook, on")
	}
	if f.Backups {
		line(fmt.Sprintf("The network sends encrypted backups of its state, with the data above, to %d storage targets "+
			"of the organization.", f.BackupTargets), "automatic backups, on")
	}
	if f.Idps > 0 {
		scim := ""
		if f.Scim {
			scim = "; an identity provider also sends the users and groups (SCIM)"
		}
		line(fmt.Sprintf("The network keeps the identity of your login at %d identity providers (the key, the login and "+
			"the groups)%s.", f.Idps, scim), "identity providers")
	}
	if f.ExitOffers > 0 {
		line("Some devices send their internet traffic through an exit node of the network: the operator of the exit "+
			"node can see it.", "exit offers")
	}
	if gen >= 2 && f.IdentityServices+f.IdentityOffers+f.IdentityNamespaces > 0 {
		var on []string
		for _, c := range []struct {
			n         int
			one, more string
		}{{f.IdentityServices, "service", "services"}, {f.IdentityOffers, "offer", "offers"},
			{f.IdentityNamespaces, "namespace of a Kubernetes cluster", "namespaces of Kubernetes clusters"}} {
			switch {
			case c.n == 1:
				on = append(on, "1 "+c.one)
			case c.n > 1:
				on = append(on, fmt.Sprintf("%d %s", c.n, c.more))
			}
		}
		line("A service of the network with the identity of the caller gets your login, the names of your devices and "+
			"your groups when you connect to it. Its host (or its Kubernetes cluster) keeps a list with the login, the "+
			"device names, the groups, the addresses in the network and the keys of each user whom the policy permits to "+
			"connect, also before a connection. The operator of the host or of the cluster can record them.",
			"identity of the caller, on: "+strings.Join(on, ", "))
	}
	if gen >= 2 && f.IdentityClasses > 0 {
		classes := "1 workload class"
		if f.IdentityClasses > 1 {
			classes = fmt.Sprintf("%d workload classes", f.IdentityClasses)
		}
		line("An application of a workload class with the identity of the caller gets your login, the names of your "+
			"devices and your groups when you connect to it. Each of its instances keeps a list with the login, the "+
			"device names, the groups, the addresses in the network and the keys of each user whom the policy permits to "+
			"connect, also before a connection. The operator of the application can record them.",
			"identity of the caller, on: "+classes)
	}
	if f.Gatekeepers > 0 {
		gk := "1 gatekeeper"
		if f.Gatekeepers > 1 {
			gk = fmt.Sprintf("%d gatekeepers", f.Gatekeepers)
		}
		line("A system of the organization (a gatekeeper, for example the device management) can restrict your devices. "+
			"It reads the IDs, the names, the states and the keys of the devices of its scope. The network records its "+
			"verdicts on your devices with their reasons and texts; you and the admins see them.", "gatekeepers: "+gk)
		if f.Presence && f.GatekeeperPresence > 0 { // ListPresence needs the view of the connected devices on
			line("A gatekeeper also reads when the server nodes last saw the devices of its scope.",
				fmt.Sprintf("gatekeeper presence: %d of %d", f.GatekeeperPresence, f.Gatekeepers))
		}
	}
	if f.Telemetry {
		line("The server nodes send their metrics and traces to a telemetry receiver of the organization; these have "+
			"no content of your traffic.", "telemetry export, on")
	}
	b.WriteString("The network never records the content of your traffic.\n")
	return b.String()
}

// ExitOffer is one exit offer with the mode required, for the notice before the full tunnel.
type ExitOffer struct {
	Target     string   // profile:<name> or group:<name>
	ExitNodes  []string // the names
	KillSwitch string   // on, off or default
}

// ExitNoticeText is the notice before the full tunnel (generator version 1).
func ExitNoticeText(offers []ExitOffer) string {
	var b strings.Builder
	b.WriteString("Your admin sends all the internet traffic of some devices through an exit node of the network. On " +
		"such a device, the operator of the exit node can see and record the internet traffic of the device.\n")
	sorted := slices.Clone(offers)
	slices.SortFunc(sorted, func(a, c ExitOffer) int { return strings.Compare(a.Target, c.Target) })
	for _, o := range sorted {
		nodes := "an exit node that the admin selects later"
		if len(o.ExitNodes) > 0 {
			nodes = "the exit node " + strings.Join(slices.Sorted(slices.Values(o.ExitNodes)), " or ")
		}
		fmt.Fprintf(&b, "- The devices of %s: through %s; the kill switch is %s.\n", o.Target, nodes, o.KillSwitch)
	}
	b.WriteString("With the kill switch on, the device sends no internet traffic when the exit node is not reachable.\n")
	return b.String()
}

// WithOwn is the text of a generated document: the own text of the admin (can be empty), then the generated text.
func WithOwn(own, generated string) string {
	if own == "" {
		return generated
	}
	return strings.TrimRight(own, "\n") + "\n\n" + generated
}
