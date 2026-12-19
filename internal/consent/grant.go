package consent

// The debug grant (release 0.40, plan 47 §6.1, ADR-0077): the limits that an owner sets in the document, their
// defaults and maxima (the state machine and the agent have the same), and the text of the limits that Magrathea
// makes (the generator).

import (
	"crypto/sha256"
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
	DebugGrantGenerator = 1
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
	out := &signv1.DebugGrant{MaxSessionMs: g.GetMaxSessionMs(), Mcp: g.GetMcp(), PauseMs: g.GetPauseMs()}
	if out.MaxSessionMs == 0 {
		out.MaxSessionMs = DefaultGrantSession.Milliseconds()
	}
	if out.MaxSessionMs < MinGrantSession.Milliseconds() || out.MaxSessionMs > MaxGrantSession.Milliseconds() {
		return nil, fmt.Errorf("the longest session must be %s to %s", MinGrantSession, MaxGrantSession)
	}
	if out.PauseMs == 0 {
		out.PauseMs = DefaultGrantPause.Milliseconds()
	}
	if out.PauseMs < MinGrantPause.Milliseconds() || out.PauseMs > MaxGrantPause.Milliseconds() {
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
	return out, nil
}

// scopeWords are the scopes in words, for the text of the limits.
var scopeWords = map[string]string{
	"state":   "the state of the device (the status, the settings, the configuration version)",
	"network": "the network data (the tunnels, the DNS, the exit node)",
	"logs":    "the logs of the agent",
	"metrics": "the metrics of the agent",
}

// DebugGrantText is the text of the limits (generator version 1): the same text for the same limits.
func DebugGrantText(g *signv1.DebugGrant) string {
	var b strings.Builder
	fmt.Fprintf(&b, "With this grant, an owner or an admin of the network can start a debug session on this device "+
		"without your confirmation. A session is at most %s long.\n", Words(time.Duration(g.GetMaxSessionMs())*time.Millisecond))
	b.WriteString("In a session, a user with the role debugger can read:\n")
	for _, s := range GrantScopes {
		if slices.Contains(g.GetScopes(), s) {
			fmt.Fprintf(&b, "- %s\n", scopeWords[s])
		}
	}
	if g.GetMcp() {
		b.WriteString("The debugger can also read through an AI tool (an MCP session).\n")
	} else {
		b.WriteString("No AI tool (MCP session) can read the data.\n")
	}
	b.WriteString("A debugger never gets keys, tokens or the content of your traffic, and can not run commands on this " +
		"device. Each query is in the audit log.\n")
	fmt.Fprintf(&b, "This device shows each session. You can end a session at each time; then no admin can start a new "+
		"session for %s. You can withdraw this grant at each time.\n", Words(time.Duration(g.GetPauseMs())*time.Millisecond))
	return b.String()
}

// GrantText is the text of a version of a debug grant: the own text of the admin (can be empty), then the text of
// the limits.
func GrantText(own string, g *signv1.DebugGrant) string {
	if own == "" {
		return DebugGrantText(g)
	}
	return strings.TrimRight(own, "\n") + "\n\n" + DebugGrantText(g)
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
		LockedSettings: d.GetLockedSettings(), Attachments: d.GetAttachments()})
}

// CheckGrantText checks that the text of a debug grant ends with the text of its limits: the user reads the limits
// that the agent enforces.
func CheckGrantText(d *apiv1.Document) error {
	if d.GetGenerator() != DebugGrantGenerator || d.GetDebugGrant() == nil {
		return fmt.Errorf("the debug grant %s: generator %d (this release knows %d)", d.GetId(), d.GetGenerator(),
			DebugGrantGenerator)
	}
	if !strings.HasSuffix(d.GetText(), DebugGrantText(d.GetDebugGrant())) {
		return fmt.Errorf("the debug grant %s: the text does not have the text of its limits", d.GetId())
	}
	return nil
}
