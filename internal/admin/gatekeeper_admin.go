package admin

// The gatekeepers for the admins (release 0.60, plan 79 §4.7, §4.10): the frontends (the CLI, the web GUI, the TUI
// and MCP) build the operations here. The machine of the admin makes the key of a new gatekeeper and of a key
// rotation; the state has only the public key, and the token (MGK1:…) is shown one time.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// The defaults of the frontends for a new gatekeeper (plan 79 §4.5, §4.7). The state machine keeps a percent of 0 as
// 0; the frontends give 2 and 5. The counts and the times of 0 get their defaults in the state machine (the same
// values as here).
const (
	DefaultGatekeeperLife  = 90 * 24 * time.Hour
	DefaultBrakeCount      = 10
	DefaultBrakePercent    = 2
	DefaultWindowCount     = 30
	DefaultWindowPercent   = 5
	DefaultGatekeeperFresh = 24 * time.Hour
	DefaultGatekeeperGrace = 7 * 24 * time.Hour
	DefaultExemption       = 24 * time.Hour
	MaxExemption           = 7 * 24 * time.Hour
)

// Gatekeepers returns the gatekeepers and the exemptions of the network.
func (c *Client) Gatekeepers(ctx context.Context) (*apiv1.ListGatekeepersResponse, error) {
	var resp *connect.Response[apiv1.ListGatekeepersResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListGatekeepers(ctx, connect.NewRequest(&apiv1.ListGatekeepersRequest{}))
		return err
	}); err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// Gatekeeper finds a gatekeeper by its name or its ID.
func (c *Client) Gatekeeper(ctx context.Context, ref string) (*apiv1.GatekeeperInfo, error) {
	l, err := c.Gatekeepers(ctx)
	if err != nil {
		return nil, err
	}
	return FindGatekeeper(l, ref)
}

// FindGatekeeper finds a gatekeeper of the list by its name or its ID.
func FindGatekeeper(l *apiv1.ListGatekeepersResponse, ref string) (*apiv1.GatekeeperInfo, error) {
	for _, g := range l.GetGatekeepers() {
		if g.GetName() == ref || g.GetId() == ref {
			return g, nil
		}
	}
	if !l.GetEnabled() {
		return nil, fmt.Errorf("no gatekeeper %q: the gatekeepers need the feature gatekeeper/verdicts on all server "+
			"nodes", ref)
	}
	return nil, fmt.Errorf("no gatekeeper %q", ref)
}

// liveGatekeeper finds a gatekeeper that is not revoked or expired.
func (c *Client) liveGatekeeper(ctx context.Context, ref string) (*apiv1.GatekeeperInfo, error) {
	g, err := c.Gatekeeper(ctx, ref)
	if err != nil {
		return nil, err
	}
	if g.GetRevokedMs() > 0 {
		return nil, fmt.Errorf("the gatekeeper %s is %s", g.GetName(), GatekeeperState(g))
	}
	return g, nil
}

// GatekeeperSpec are the values of a new or a changed gatekeeper. A nil value gets the default (create) or keeps the
// current value (set). The scope is a group or a profile (one of them; empty: keep).
type GatekeeperSpec struct {
	Name, Group, Profile, Mode                           string
	Fresh, Grace, JoinGrace, Expires                     *time.Duration
	BrakeCount, BrakePercent, WindowCount, WindowPercent *uint32
	Help                                                 *string
}

// settings applies the spec to the settings base (nil: a new gatekeeper with the defaults).
func (c *Client) gatekeeperSettings(ctx context.Context, s GatekeeperSpec, base *raftv1.GatekeeperSettings) (*raftv1.GatekeeperSettings, error) {
	var o *raftv1.GatekeeperSettings
	if base != nil {
		o = &raftv1.GatekeeperSettings{ScopeKind: base.GetScopeKind(), ScopeId: base.GetScopeId(), Mode: base.GetMode(),
			FreshMs: base.GetFreshMs(), GraceMs: base.GetGraceMs(), JoinGraceMs: base.GetJoinGraceMs(),
			BrakeCount: base.GetBrakeCount(), BrakePercent: base.GetBrakePercent(), WindowCount: base.GetWindowCount(),
			WindowPercent: base.GetWindowPercent(), Presence: base.GetPresence(), Help: base.GetHelp(),
			ExpiresMs: base.GetExpiresMs(), Destinations: base.GetDestinations()}
	} else {
		o = &raftv1.GatekeeperSettings{Mode: "verdict", FreshMs: DefaultGatekeeperFresh.Milliseconds(),
			GraceMs: DefaultGatekeeperGrace.Milliseconds(), BrakeCount: DefaultBrakeCount,
			BrakePercent: DefaultBrakePercent, WindowCount: DefaultWindowCount, WindowPercent: DefaultWindowPercent,
			ExpiresMs: c.Now().Add(DefaultGatekeeperLife).UnixMilli()}
	}
	switch {
	case s.Group != "" && s.Profile != "":
		return nil, fmt.Errorf("the scope is a group or a profile, not both")
	case s.Group != "":
		id, err := c.GroupID(ctx, s.Group)
		if err != nil {
			return nil, err
		}
		o.ScopeKind, o.ScopeId = "group", id
	case s.Profile != "":
		p, err := c.Profile(ctx, s.Profile)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("no profile %q", s.Profile)
		}
		o.ScopeKind, o.ScopeId = "profile", p.GetId()
	case base == nil:
		return nil, fmt.Errorf("a new gatekeeper needs its scope: a group or a profile")
	}
	if s.Mode != "" {
		if s.Mode != "verdict" && s.Mode != "required" {
			return nil, fmt.Errorf("the mode %q: verdict or required", s.Mode)
		}
		o.Mode = s.Mode
	}
	ms := func(dst *int64, d *time.Duration) {
		if d != nil {
			*dst = d.Milliseconds()
		}
	}
	ms(&o.FreshMs, s.Fresh)
	ms(&o.GraceMs, s.Grace)
	ms(&o.JoinGraceMs, s.JoinGrace)
	if s.Expires != nil {
		o.ExpiresMs = c.Now().Add(*s.Expires).UnixMilli()
	}
	for _, v := range []struct {
		dst *uint32
		src *uint32
	}{{&o.BrakeCount, s.BrakeCount}, {&o.BrakePercent, s.BrakePercent}, {&o.WindowCount, s.WindowCount},
		{&o.WindowPercent, s.WindowPercent}} {
		if v.src != nil {
			*v.dst = *v.src
		}
	}
	if s.Help != nil {
		o.Help = strings.TrimSpace(*s.Help)
	}
	return o, nil
}

// CreateGatekeeperOp makes the key of a new gatekeeper and its operation (critical): it returns the operation and
// the seed of the key (the token; a secret).
func (c *Client) CreateGatekeeperOp(ctx context.Context, s GatekeeperSpec) (*raftv1.CreateGatekeeper, []byte, error) {
	if s.Name == "" {
		return nil, nil, fmt.Errorf("a gatekeeper needs a name")
	}
	settings, err := c.gatekeeperSettings(ctx, s, nil)
	if err != nil {
		return nil, nil, err
	}
	id, err := c.NewID(ids.Gatekeeper)
	if err != nil {
		return nil, nil, err
	}
	seed, pub, err := NewMachineSeed()
	if err != nil {
		return nil, nil, err
	}
	return &raftv1.CreateGatekeeper{Id: id, Name: s.Name, PublicKey: pub, Settings: settings}, seed, nil
}

// GatekeeperToken is the text of the token of the gatekeeper id with the seed: the network fingerprint and the
// targets come from the agent of this device (as a proposer token).
func (c *Client) GatekeeperToken(ctx context.Context, id string, seed []byte) (string, error) {
	fp, targets, err := c.ProposerTargets(ctx)
	if err != nil {
		return "", err
	}
	return EncodeGatekeeperToken(&apiv1.GatekeeperToken{Version: 1, NetworkId: c.NetworkID(), NetworkFingerprint: fp,
		Targets: targets, GatekeeperId: id, Seed: seed})
}

// SetGatekeeperOp changes the settings of a gatekeeper: the values of the spec, the others stay. The class comes from
// the effect (a larger power is critical).
func (c *Client) SetGatekeeperOp(ctx context.Context, ref string, s GatekeeperSpec) (*raftv1.SetGatekeeper, error) {
	g, err := c.liveGatekeeper(ctx, ref)
	if err != nil {
		return nil, err
	}
	if s.Name != "" && s.Name != g.GetName() {
		return nil, fmt.Errorf("the name of a gatekeeper does not change (%s)", g.GetName())
	}
	settings, err := c.gatekeeperSettings(ctx, s, g.GetSettings())
	if err != nil {
		return nil, err
	}
	return &raftv1.SetGatekeeper{GatekeeperId: g.GetId(), Settings: settings}, nil
}

// RotateGatekeeperKeyOp makes a new key of a gatekeeper (critical): it returns the operation, the ID of the
// gatekeeper and the seed of the new key (the new token). The old key is refused at once; the causes stay.
func (c *Client) RotateGatekeeperKeyOp(ctx context.Context, ref string) (*raftv1.RotateGatekeeperKey, []byte, error) {
	g, err := c.liveGatekeeper(ctx, ref)
	if err != nil {
		return nil, nil, err
	}
	seed, pub, err := NewMachineSeed()
	if err != nil {
		return nil, nil, err
	}
	return &raftv1.RotateGatekeeperKey{GatekeeperId: g.GetId(), PublicKey: pub}, seed, nil
}

// GatekeeperActions are the actions of GatekeeperOp.
var GatekeeperActions = []string{"pause", "resume", "revoke", "apply", "drop"}

// GatekeeperOp is pause, resume, revoke, or the decision on the held entries of the brake (apply or drop).
func (c *Client) GatekeeperOp(ctx context.Context, ref, action string) (*raftv1.Operation, error) {
	g, err := c.liveGatekeeper(ctx, ref)
	if err != nil {
		return nil, err
	}
	id := g.GetId()
	switch action {
	case "pause":
		return Op(&raftv1.PauseGatekeeper{GatekeeperId: id}), nil
	case "resume":
		return Op(&raftv1.ResumeGatekeeper{GatekeeperId: id}), nil
	case "revoke":
		return Op(&raftv1.RevokeGatekeeper{GatekeeperId: id}), nil
	case "apply", "drop":
		if len(g.GetHeld()) == 0 && g.GetBrakedMs() == 0 {
			return nil, fmt.Errorf("the gatekeeper %s has no brake and no held entries", g.GetName())
		}
		return Op(&raftv1.DecideGatekeeperHold{GatekeeperId: id, Apply: action == "apply"}), nil
	}
	return nil, fmt.Errorf("the action %q: %s", action, strings.Join(GatekeeperActions, ", "))
}

// ExemptDeviceOp is the exemption of a device (medium): it holds all causes of the gatekeepers of the device until
// the end (0: DefaultExemption; at most MaxExemption). The reason is necessary. An exemption of an own device needs
// an approver who is not the author.
func (c *Client) ExemptDeviceOp(ctx context.Context, device string, d time.Duration, reason string) (*raftv1.ExemptDevice, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, fmt.Errorf("an exemption needs a reason")
	}
	if d == 0 {
		d = DefaultExemption
	}
	if d < 0 || d > MaxExemption {
		return nil, fmt.Errorf("the exemption %s: at most %s", d, MaxExemption)
	}
	dev, err := c.Device(ctx, device)
	if err != nil {
		return nil, err
	}
	return &raftv1.ExemptDevice{DeviceId: dev.GetId(), UntilMs: c.Now().Add(d).UnixMilli(), Reason: reason}, nil
}

// UnexemptDeviceOp ends the exemption of a device at once (low).
func (c *Client) UnexemptDeviceOp(ctx context.Context, device string) (*raftv1.ExemptDevice, error) {
	dev, err := c.Device(ctx, device)
	if err != nil {
		return nil, err
	}
	return &raftv1.ExemptDevice{DeviceId: dev.GetId(), End: true}, nil
}

// GatekeeperState is the state of a gatekeeper in words: revoked, expired, or active with paused, braked and
// "required stopped" (for example "active, paused, braked").
func GatekeeperState(g *apiv1.GatekeeperInfo) string {
	if r := g.GetRevokedMs(); r > 0 {
		if r >= g.GetSettings().GetExpiresMs() { // the step ended it at its expiry (plan 79 step d)
			return "expired"
		}
		return "revoked"
	}
	parts := []string{"active"}
	if g.GetPausedMs() > 0 {
		parts = append(parts, "paused")
	}
	if g.GetBrakedMs() > 0 {
		parts = append(parts, "braked")
	}
	if g.GetRequiredStoppedMs() > 0 {
		parts = append(parts, "required stopped")
	}
	return strings.Join(parts, ", ")
}

// GatekeeperText is the summary of a gatekeeper in one line: the scope, the mode, the causes, the brake and the
// expiry.
func GatekeeperText(g *apiv1.GatekeeperInfo) string {
	st := g.GetSettings()
	s := fmt.Sprintf("%s %s, mode %s", st.GetScopeKind(), textsafe.Clean(g.GetScopeName()), st.GetMode())
	if g.GetRevokedMs() > 0 {
		return s
	}
	s += fmt.Sprintf(", restricts %d of %d devices, brake %d/%d in 1 hour and %d/%d in 72 hours", g.GetCauses(),
		g.GetScopeDevices(), g.GetBrakeHour(), g.GetBrakeHourLimit(), g.GetBrakeWindow(), g.GetBrakeWindowLimit())
	if n := len(g.GetHeld()); n > 0 {
		s += fmt.Sprintf(", %d held", n)
	}
	return s + ", until " + time.UnixMilli(st.GetExpiresMs()).Local().Format(time.DateOnly)
}

// HeldText is a held entry in one line: the device, the time, the reason or "missing report", and the text of the
// gatekeeper (not verified).
func HeldText(h *apiv1.HeldVerdict) string {
	s := textsafe.Clean(h.GetDeviceName()) + ", held " + time.UnixMilli(h.GetHeldMs()).Local().Format("2006-01-02 15:04")
	if h.GetMissing() {
		return s + ": no current report (mode required)"
	}
	s += ": " + textsafe.Clean(h.GetReason())
	if h.GetEndMs() > 0 {
		s += " until " + time.UnixMilli(h.GetEndMs()).Local().Format("2006-01-02 15:04")
	}
	if t := h.GetText(); t != "" {
		s += " (message, not verified: " + textsafe.Clean(t) + ")"
	}
	return s
}

// ExemptionText is an exemption in one line.
func ExemptionText(e *apiv1.DeviceExemption) string {
	state := "ended"
	if e.GetActive() {
		state = "until " + time.UnixMilli(e.GetUntilMs()).Local().Format("2006-01-02 15:04")
	}
	s := fmt.Sprintf("%s: %s, by %s: %s", textsafe.Clean(e.GetDeviceName()), state, textsafe.Clean(e.GetBy()),
		textsafe.Clean(e.GetReason()))
	if e.GetRecent() > 1 {
		s += fmt.Sprintf(" (%d exemptions in 30 days)", e.GetRecent())
	}
	return s
}
