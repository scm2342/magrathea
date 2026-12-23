package consent

// The debug grant (release 0.40, plan 47 §6.1, ADR-0077): the limits that an owner sets in the document, their
// defaults and maxima (the state machine and the agent have the same), and the text of the limits that Magrathea
// makes (the generator).

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

const (
	// KindAcknowledgement and KindGrant are the kinds of the documents of this release (plan 47 §2).
	KindAcknowledgement = "acknowledgement"
	KindGrant           = "grant"
	// TypeDebugGrant is the debug grant (plan 47 §6.1): a device grant.
	TypeDebugGrant = "debug-grant"
	// DebugGrantGenerator is the version of the text of the limits (DebugGrantText). A new text is a new version.
	// Version 2 (S-467, SR-2026-12-22) names the local networks, the DNS servers of the local network and the lines of
	// Nebula; an agent gives them in a session of an admin only under a grant of the version 2. Version 3 (plan 65
	// step b) names the history of the new tunnels and the histogram of the connect times.
	DebugGrantGenerator = 3
	// AccepterDevice is the accepter of a device grant (Acceptance.accepter).
	AccepterDevice = "device"
)

// The limits of a debug grant.
const (
	DefaultGrantSession = 2 * time.Hour
	MinGrantSession     = time.Minute
	MaxGrantSession     = 24 * time.Hour
	DefaultGrantPause   = 24 * time.Hour
	MinGrantPause       = time.Hour
	MaxGrantPause       = 30 * 24 * time.Hour
	// MaxGrantValid is the longest validity of the acceptance of a grant (the end of the grant).
	MaxGrantValid = 365 * 24 * time.Hour
)

// GrantScopes are the scopes of the debug mode, in their order; DefaultGrantScopes is the default of a grant.
var (
	GrantScopes        = []string{"state", "network", "logs", "metrics"}
	DefaultGrantScopes = []string{"network", "state"}
)

// NormalizeDebugGrant returns the limits with the defaults for the zero values and the scopes sorted, or an error
// for a limit outside its range. The state machine stores and hashes the normalized limits.
func NormalizeDebugGrant(g *signv1.DebugGrant) (*signv1.DebugGrant, error) {
	out := &signv1.DebugGrant{MaxSessionMs: g.GetMaxSessionMs(), Mcp: g.GetMcp(), PauseMs: g.GetPauseMs(),
		NoSessionEnd: g.GetNoSessionEnd(), NoUserEnd: g.GetNoUserEnd(), EndMs: g.GetEndMs()}
	if out.EndMs < 0 {
		return nil, errors.New("the end of the grant must be a time, or 0 (no end)")
	}
	switch {
	case out.NoSessionEnd: // plan 65 §5: no longest session
		out.MaxSessionMs = 0
	case out.MaxSessionMs == 0:
		out.MaxSessionMs = DefaultGrantSession.Milliseconds()
	}
	if !out.NoSessionEnd && (out.MaxSessionMs < MinGrantSession.Milliseconds() || out.MaxSessionMs > MaxGrantSession.Milliseconds()) {
		return nil, fmt.Errorf("the longest session must be %s to %s", MinGrantSession, MaxGrantSession)
	}
	switch {
	case out.NoUserEnd: // plan 65 §5: the pause applies only when the user can end a session
		out.PauseMs = 0
	case out.PauseMs == 0:
		out.PauseMs = DefaultGrantPause.Milliseconds()
	}
	if !out.NoUserEnd && (out.PauseMs < MinGrantPause.Milliseconds() || out.PauseMs > MaxGrantPause.Milliseconds()) {
		return nil, fmt.Errorf("the pause must be %s to %s", MinGrantPause, MaxGrantPause)
	}
	scopes := g.GetScopes()
	if len(scopes) == 0 {
		scopes = DefaultGrantScopes
	}
	for _, s := range scopes {
		if !slices.Contains(GrantScopes, s) {
			return nil, fmt.Errorf("scope %q (%s)", s, strings.Join(GrantScopes, ", "))
		}
	}
	out.Scopes = slices.Compact(slices.Sorted(slices.Values(scopes)))
	if out.NoSessionEnd && slices.Contains(out.Scopes, "logs") { // question 559 (c)
		return nil, errors.New("a session without an end gets no scope logs (logs over months can show where a " +
			"device is)")
	}
	return out, nil
}

// scopeWords are the scopes in words for each generator version, for the text of the limits. Do not change the
// words of a version: the agents of the devices check the text of a grant against them.
var scopeWords = map[uint32]map[string]string{
	1: {
		"state":   "the state of the device (the status, the settings, the configuration version)",
		"network": "the network data (the tunnels, the DNS, the exit node)",
		"logs":    "the logs of the agent",
		"metrics": "the metrics of the agent",
	},
	2: {
		"state": "the state of the device (the status, the settings, the configuration version), with the local " +
			"networks that overlap a route of the network",
		"network": "the network data (the tunnels with the addresses in the internet of the devices that this device " +
			"talks to, the DNS, the exit node), the routes, the local networks and the DNS servers of the local network " +
			"of this device (they tell where the device is)",
		"logs": "the logs of the agent and of Nebula, with the names and the addresses in the internet of the devices " +
			"that this device talks to (at the log level debug, also the addresses and the ports of dropped packets)",
		"metrics": "the metrics of the agent",
	},
	3: {
		"state": "the state of the device (the status, the settings, the configuration version), with the local " +
			"networks that overlap a route of the network",
		"network": "the network data (the tunnels with the addresses in the internet of the devices that this device " +
			"talks to, the DNS, the exit node), the routes, the local networks and the DNS servers of the local network " +
			"of this device (they tell where the device is), and the new tunnels of this device (at most 200: the peer, " +
			"the time and the path of each one, the time until each one carried traffic, and the handshake tries)",
		"logs": "the logs of the agent and of Nebula, with the names and the addresses in the internet of the devices " +
			"that this device talks to (at the log level debug, also the addresses and the ports of dropped packets)",
		"metrics": "the metrics of the agent, with a histogram of the times until new tunnels carried traffic (without " +
			"the peers)",
	},
}

// noMCPText is the sentence of a grant without MCP (S-487, SR-2026-12-23): it names the control, the MCP server of
// Magrathea; a reader can still copy the data that the reader reads into another tool.
const noMCPText = "The MCP server of Magrathea does not give the data to an AI tool. A reader can still copy the data " +
	"into other programs."

// ScopeWords is the scope in the words of the current generator: the frontends show it in the question before a
// debug session.
func ScopeWords(scope string) string { return scopeWords[DebugGrantGenerator][scope] }

// DebugGrantText is the text of the limits of the current generator version: the same text for the same limits.
func DebugGrantText(g *signv1.DebugGrant) string {
	return DebugGrantTextVersion(g, DebugGrantGenerator)
}

// DebugGrantTextVersion is the text of the limits of the generator version (1 or 2).
func DebugGrantTextVersion(g *signv1.DebugGrant, generator uint32) string {
	words := scopeWords[generator]
	var b strings.Builder
	session := "A session is at most " + Words(time.Duration(g.GetMaxSessionMs())*time.Millisecond) + " long."
	if generator >= 3 && g.GetNoSessionEnd() {
		session = "A session has no end."
	}
	fmt.Fprintf(&b, "With this grant, an owner or an admin of the network can start a debug session on this device "+
		"without your confirmation. %s\n", session)
	b.WriteString("In a session, a user with the role debugger can read:\n")
	for _, s := range GrantScopes {
		if slices.Contains(g.GetScopes(), s) {
			fmt.Fprintf(&b, "- %s\n", words[s])
		}
	}
	switch {
	case g.GetMcp():
		b.WriteString("The debugger can also read through an AI tool (an MCP session).\n")
	case generator >= 3:
		b.WriteString(noMCPText + "\n")
	default:
		b.WriteString("No AI tool (MCP session) can read the data.\n")
	}
	b.WriteString("A debugger never gets keys, tokens or the content of your traffic, and can not run commands on this " +
		"device. Each query is in the audit log.\n")
	if generator >= 3 && g.GetNoUserEnd() {
		b.WriteString("This device shows each session. You can not end a session of an admin. You can end it only when " +
			"you withdraw this grant; when an admin requires this grant, this device then loses the access to the network " +
			"at once. You can withdraw this grant at each time.\n")
	} else {
		fmt.Fprintf(&b, "This device shows each session. You can end a session at each time; then no admin can start a "+
			"new session for %s. You can withdraw this grant at each time.\n", Words(time.Duration(g.GetPauseMs())*time.Millisecond))
	}
	if generator >= 3 {
		// Plan 65 §5 (question 562): the indicator is best effort.
		b.WriteString("A notification can be turned off on the device. magrathea status and the app always show the " +
			"session.\n")
		b.WriteString(grantEndText(g.GetEndMs()) + "\n")
	}
	return b.String()
}

// LimitsText is the text of the limits of a debug grant in the generator version of the document.
func LimitsText(d *apiv1.Document) string {
	return DebugGrantTextVersion(d.GetDebugGrant(), d.GetGenerator())
}

// GrantText is the text of a version of a debug grant of the current generator: the own text of the admin (can be
// empty), then the text of the limits.
func GrantText(own string, g *signv1.DebugGrant) string {
	return GrantTextVersion(own, g, DebugGrantGenerator)
}

// GrantTextVersion is GrantText in the generator version.
func GrantTextVersion(own string, g *signv1.DebugGrant, generator uint32) string {
	if own == "" {
		return DebugGrantTextVersion(g, generator)
	}
	return strings.TrimRight(own, "\n") + "\n\n" + DebugGrantTextVersion(g, generator)
}

// Words is a duration in words: days, hours or minutes.
func Words(d time.Duration) string {
	unit := func(n int64, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return unit(int64(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return unit(int64(d/time.Hour), "hour")
	default:
		return unit(int64(d/time.Minute), "minute")
	}
}

// HashVersion is the hash of a version of a document (plan 47 §3.3): SHA-256 of its deterministic encoding.
func HashVersion(v *raftv1.DocumentVersion) []byte {
	b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(v)
	h := sha256.Sum256(b)
	return h[:]
}

// DocumentHash is the hash of the version of the document d of the network (the frontends and the agent check the
// text and the limits that they show).
func DocumentHash(networkID string, d *apiv1.Document) []byte {
	return HashVersion(&raftv1.DocumentVersion{NetworkId: networkID, DocumentId: d.GetId(), Kind: d.GetKind(),
		Type: d.GetType(), Title: d.GetTitle(), Text: d.GetText(), Version: d.GetVersion(), Generator: d.GetGenerator(),
		DebugGrant: d.GetDebugGrant(), DeviceId: d.GetDeviceId(), Carrier: d.GetCarrier(),
		LockedSettings: d.GetLockedSettings(), Attachments: d.GetAttachments(), Reporting: d.GetReporting()})
}

// CheckGrantText checks that the text of a debug grant ends with the text of its limits: the user reads the limits
// that the agent enforces.
func CheckGrantText(d *apiv1.Document) error {
	if d.GetGenerator() < 3 && NewGrantLimits(d.GetDebugGrant()) {
		return fmt.Errorf("the debug grant %s: its limits need the generator version 3", d.GetId())
	}
	if _, ok := scopeWords[d.GetGenerator()]; !ok || d.GetDebugGrant() == nil {
		return fmt.Errorf("the debug grant %s: generator %d (this release knows 1 to %d)", d.GetId(), d.GetGenerator(),
			DebugGrantGenerator)
	}
	if !strings.HasSuffix(d.GetText(), LimitsText(d)) {
		return fmt.Errorf("the debug grant %s: the text does not have the text of its limits", d.GetId())
	}
	return nil
}
