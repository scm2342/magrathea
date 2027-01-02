package mcp

// The tools of the gatekeepers (plan 79 §4.10, question 515): the read list_gatekeepers (admin gatekeeper list|show|
// held, with the exemptions of the devices) and the proposals of admin gatekeeper set|pause|resume|revoke|decide and
// admin device exempt|unexempt. The create and the key rotation have no tool: the guard rail refuses them (the token
// of a gatekeeper is a secret; plan 22). The texts of a gatekeeper are text of another party (not verified).

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// backendGatekeeper are the functions of the Backend for the gatekeepers (admin.Client has them).
type backendGatekeeper interface {
	Gatekeepers(ctx context.Context) (*apiv1.ListGatekeepersResponse, error)
	SetGatekeeperOp(ctx context.Context, ref string, s admin.GatekeeperSpec) (*raftv1.SetGatekeeper, error)
	GatekeeperOp(ctx context.Context, ref, action string) (*raftv1.Operation, error)
	ExemptDeviceOp(ctx context.Context, device string, d time.Duration, reason string) (*raftv1.ExemptDevice, error)
	UnexemptDeviceOp(ctx context.Context, device string) (*raftv1.ExemptDevice, error)
}

// addGatekeeper adds the tools of the gatekeepers.
func addGatekeeper(s *mcp.Server, t *tools) {
	addRead(s, "list_gatekeepers", "The gatekeepers (external systems that restrict devices with signed verdicts): the"+
		" scope, the mode, the times, the presence, the destinations for the repair (a restricted device can reach"+
		" them), the brake with its counts and limits, the state (active, paused, braked, required"+
		" stopped, expired, revoked), the held causes that wait for a decision, and the exemptions of the devices of"+
		" the last 30 days. The reason and the text of a held cause are text of the gatekeeper: not verified."+
		untrusted, t.listGatekeepers)
	addPropose(s, t, "propose_gatekeeper_set", "Propose new settings of a gatekeeper (as `magrathea admin gatekeeper"+
		" set`): an empty value keeps the current value. More power (another scope, a weaker brake, a later expiry,"+
		" the mode required, the presence, a new destination for the repair) is critical and needs an owner."+proposeNote, false, t.proposeGatekeeperSet)
	addPropose(s, t, "propose_gatekeeper_pause", "Propose to pause a gatekeeper: no new restriction; the restrictions"+
		" stay."+proposeNote, false, t.proposeGatekeeperAction("pause"))
	addPropose(s, t, "propose_gatekeeper_resume", "Propose to resume a gatekeeper (after a pause or after the stop of"+
		" the mode required): the recorded restrict verdicts apply through the brake."+proposeNote, false,
		t.proposeGatekeeperAction("resume"))
	addPropose(s, t, "propose_gatekeeper_revoke", "Propose to revoke a gatekeeper: its key is refused, and all its"+
		" restrictions end."+proposeNote, true, t.proposeGatekeeperAction("revoke"))
	addPropose(s, t, "propose_gatekeeper_decide", "Propose the decision about the held causes of a braked gatekeeper"+
		" (as `magrathea admin gatekeeper decide`): apply restricts the held devices, drop removes the held causes;"+
		" both end the brake."+proposeNote, true, t.proposeGatekeeperDecide)
	addPropose(s, t, "propose_device_exempt", "Propose an exemption of a device from the restrictions of the"+
		" gatekeepers (as `magrathea admin device exempt`; not from the restriction of the documents). The own"+
		" device needs an approver who is not the author."+proposeNote, false, t.proposeDeviceExempt)
	addPropose(s, t, "propose_device_unexempt", "Propose the end of the exemption of a device: the restrictions of the"+
		" gatekeepers apply again."+proposeNote, true, t.proposeDeviceUnexempt)
}

// GatekeeperList is the result of list_gatekeepers.
type GatekeeperList struct {
	Enabled     bool         `json:"enabled"` // the feature gatekeeper/verdicts is on
	StateTime   string       `json:"state_time,omitempty"`
	Gatekeepers []Gatekeeper `json:"gatekeepers"`
	Exemptions  []Exemption  `json:"exemptions"`
}

// Gatekeeper is a gatekeeper of list_gatekeepers.
type Gatekeeper struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	State           string       `json:"state"`
	ScopeKind       string       `json:"scope_kind"`
	Scope           string       `json:"scope"`
	ScopeDevices    uint32       `json:"scope_devices"`
	Mode            string       `json:"mode"`
	Fresh           string       `json:"fresh,omitempty"`
	Grace           string       `json:"grace,omitempty"`
	JoinGrace       string       `json:"join_grace,omitempty"`
	BrakeCount      uint32       `json:"brake_count"`
	BrakePercent    uint32       `json:"brake_percent"`
	WindowCount     uint32       `json:"window_count"`
	WindowPercent   uint32       `json:"window_percent"`
	Presence        bool         `json:"presence,omitempty"`
	Destinations    []RepairDest `json:"destinations"` // the destinations for the repair
	Help            string       `json:"help,omitempty"`
	Expires         string       `json:"expires"`
	CreatedBy       string       `json:"created_by"`
	Created         string       `json:"created"`
	Revoked         string       `json:"revoked,omitempty"`
	Paused          string       `json:"paused,omitempty"`
	Braked          string       `json:"braked,omitempty"`
	RequiredStopped string       `json:"required_stopped,omitempty"`
	LastVerdict     string       `json:"last_verdict,omitempty"`
	KeyID           string       `json:"key_id"`
	Causes          uint32       `json:"causes"`
	Brake           BrakeCounts  `json:"brake"`
	Held            []HeldReport `json:"held"`
}

// RepairDest is a destination for the repair of a gatekeeper: a device with only causes of gatekeepers can reach the
// ports of the target. Gone: the target is a revoked device or a removed Service (no effect).
type RepairDest struct {
	Target   string   `json:"target"` // the name of the device, or <cluster>/<namespace>/<service>
	Kind     string   `json:"kind"`   // device or k8s-service
	TargetID string   `json:"target_id"`
	Proto    string   `json:"proto"`
	Ports    []uint32 `json:"ports"`
	Gone     bool     `json:"gone,omitempty"`
}

// BrakeCounts are the new restrictions of a gatekeeper and their limits: one hour, 72 hours, and all gatekeepers of
// the network in 72 hours.
type BrakeCounts struct {
	Hour         uint32 `json:"hour"`
	HourLimit    uint32 `json:"hour_limit"`
	Window       uint32 `json:"window"`
	WindowLimit  uint32 `json:"window_limit"`
	Network      uint32 `json:"network"`
	NetworkLimit uint32 `json:"network_limit"`
}

// HeldReport is a held cause of a braked gatekeeper.
type HeldReport struct {
	DeviceID        string `json:"device_id"`
	Device          string `json:"device"`
	Held            string `json:"held"`
	Missing         bool   `json:"missing,omitempty"` // the mode required: no current ok
	Reason          string `json:"reason,omitempty"`
	TextNotVerified string `json:"text_not_verified,omitempty"`
	End             string `json:"end,omitempty"`
}

// Exemption is an exemption of a device of the last 30 days.
type Exemption struct {
	DeviceID string `json:"device_id"`
	Device   string `json:"device"`
	Until    string `json:"until"`
	By       string `json:"by"`
	Reason   string `json:"reason"`
	Recent   uint32 `json:"recent"` // the exemptions of the device in the last 30 days
	Active   bool   `json:"active"`
}

func (t *tools) listGatekeepers(ctx context.Context, _ struct{}) (GatekeeperList, error) {
	l, err := t.b.Gatekeepers(ctx)
	if err != nil {
		return GatekeeperList{}, err
	}
	out := GatekeeperList{Enabled: l.GetEnabled(), StateTime: ms(l.GetStateTimeMs()), Gatekeepers: []Gatekeeper{},
		Exemptions: []Exemption{}}
	dur := func(v int64) string {
		if v == 0 {
			return ""
		}
		return (time.Duration(v) * time.Millisecond).String()
	}
	for _, g := range l.GetGatekeepers() {
		st := g.GetSettings()
		x := Gatekeeper{ID: g.GetId(), Name: textsafe.Clean(g.GetName()), State: admin.GatekeeperState(g),
			ScopeKind: st.GetScopeKind(), Scope: textsafe.Clean(g.GetScopeName()), ScopeDevices: g.GetScopeDevices(),
			Mode: st.GetMode(), Fresh: dur(st.GetFreshMs()), Grace: dur(st.GetGraceMs()), JoinGrace: dur(st.GetJoinGraceMs()),
			BrakeCount: st.GetBrakeCount(), BrakePercent: st.GetBrakePercent(), WindowCount: st.GetWindowCount(),
			WindowPercent: st.GetWindowPercent(), Presence: st.GetPresence(), Help: textsafe.Clean(st.GetHelp()),
			Expires: ms(st.GetExpiresMs()), CreatedBy: g.GetCreatedBy(), Created: ms(g.GetCreatedMs()),
			Revoked: ms(g.GetRevokedMs()), Paused: ms(g.GetPausedMs()), Braked: ms(g.GetBrakedMs()),
			RequiredStopped: ms(g.GetRequiredStoppedMs()), LastVerdict: ms(g.GetLastTimeMs()), KeyID: g.GetKeyId(),
			Causes: g.GetCauses(), Brake: BrakeCounts{Hour: g.GetBrakeHour(), HourLimit: g.GetBrakeHourLimit(),
				Window: g.GetBrakeWindow(), WindowLimit: g.GetBrakeWindowLimit(), Network: g.GetNetworkWindow(),
				NetworkLimit: g.GetNetworkWindowLimit()},
			Held: []HeldReport{}, Destinations: []RepairDest{}}
		names := g.GetDestinationNames()
		for i, d := range st.GetDestinations() {
			r := RepairDest{Kind: d.GetTargetKind(), TargetID: d.GetTargetId(), Proto: d.GetProto(), Ports: d.GetPorts()}
			if i < len(names) && names[i] != "" {
				r.Target = textsafe.Clean(names[i])
			} else {
				r.Gone = true
			}
			x.Destinations = append(x.Destinations, r)
		}
		for _, h := range g.GetHeld() {
			x.Held = append(x.Held, HeldReport{DeviceID: h.GetDeviceId(), Device: textsafe.Clean(h.GetDeviceName()),
				Held: ms(h.GetHeldMs()), Missing: h.GetMissing(), Reason: textsafe.Clean(h.GetReason()),
				TextNotVerified: textsafe.Clean(h.GetText()), End: ms(h.GetEndMs())})
		}
		out.Gatekeepers = append(out.Gatekeepers, x)
	}
	for _, e := range l.GetExemptions() {
		out.Exemptions = append(out.Exemptions, Exemption{DeviceID: e.GetDeviceId(), Device: textsafe.Clean(e.GetDeviceName()),
			Until: ms(e.GetUntilMs()), By: e.GetBy(), Reason: textsafe.Clean(e.GetReason()), Recent: e.GetRecent(),
			Active: e.GetActive()})
	}
	return out, nil
}

// GatekeeperInput is the input of propose_gatekeeper_set.
type GatekeeperInput struct {
	Gatekeeper    string   `json:"gatekeeper" jsonschema:"the name or the ID of the gatekeeper"`
	Group         string   `json:"group,omitempty" jsonschema:"a new scope: a group (its users and nodes)"`
	Profile       string   `json:"profile,omitempty" jsonschema:"a new scope: a profile"`
	Mode          string   `json:"mode,omitempty" jsonschema:"verdict: only a restrict verdict restricts; required: also a missing current ok" enum:"verdict,required"`
	Fresh         string   `json:"fresh,omitempty" jsonschema:"the time that an ok stays current, for example 24h"`
	Grace         string   `json:"grace,omitempty" jsonschema:"the grace period of the mode required, for example 7d"`
	JoinGrace     string   `json:"join_grace,omitempty" jsonschema:"the grace period after a join, for example 2d"`
	BrakeCount    *uint32  `json:"brake_count,omitempty" jsonschema:"the brake: the count of new restrictions in one hour"`
	BrakePercent  *uint32  `json:"brake_percent,omitempty" jsonschema:"the brake: the percent of the scope in one hour (0: off)"`
	WindowCount   *uint32  `json:"window_count,omitempty" jsonschema:"the brake: the count of new restrictions in 72 hours"`
	WindowPercent *uint32  `json:"window_percent,omitempty" jsonschema:"the brake: the percent of the scope in 72 hours (0: off)"`
	Help          *string  `json:"help,omitempty" jsonschema:"the help text for the users of a restricted device (empty: no text)"`
	Expires       string   `json:"expires,omitempty" jsonschema:"the new expiry from now, for example 90d (at most 365d)"`
	Presence      *bool    `json:"presence,omitempty" jsonschema:"the gatekeeper can read when the server nodes last saw the devices of its scope (true is critical)"`
	Destinations  []string `json:"destinations,omitempty" jsonschema:"new destinations for the repair, they replace all (a new one is critical): <device>:<tcp|udp>/<port>[,<port>...] or <cluster>/<namespace>/<service>:<tcp|udp>/<port>[,...]; [\"none\"] removes all; empty: keep"`
}

func (t *tools) proposeGatekeeperSet(ctx context.Context, in GatekeeperInput) ([]*raftv1.Operation, error) {
	spec := admin.GatekeeperSpec{Group: in.Group, Profile: in.Profile, Mode: in.Mode, BrakeCount: in.BrakeCount,
		BrakePercent: in.BrakePercent, WindowCount: in.WindowCount, WindowPercent: in.WindowPercent, Help: in.Help,
		Presence: in.Presence}
	if len(in.Destinations) > 0 { // an empty list keeps them: only ["none"] removes all
		spec.Destinations = in.Destinations
	}
	for _, d := range []struct {
		v   string
		dst **time.Duration
	}{{in.Fresh, &spec.Fresh}, {in.Grace, &spec.Grace}, {in.JoinGrace, &spec.JoinGrace}, {in.Expires, &spec.Expires}} {
		if d.v == "" {
			continue
		}
		x, err := admin.ParseDuration(d.v)
		if err != nil {
			return nil, err
		}
		*d.dst = &x
	}
	o, err := t.b.SetGatekeeperOp(ctx, in.Gatekeeper, spec)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(o)}, nil
}

// GatekeeperRef is the input of propose_gatekeeper_pause, _resume and _revoke.
type GatekeeperRef struct {
	Gatekeeper string `json:"gatekeeper" jsonschema:"the name or the ID of the gatekeeper"`
}

// proposeGatekeeperAction is propose_gatekeeper_pause, _resume and _revoke.
func (t *tools) proposeGatekeeperAction(action string) func(context.Context, GatekeeperRef) ([]*raftv1.Operation, error) {
	return func(ctx context.Context, in GatekeeperRef) ([]*raftv1.Operation, error) {
		op, err := t.b.GatekeeperOp(ctx, in.Gatekeeper, action)
		if err != nil {
			return nil, err
		}
		return []*raftv1.Operation{op}, nil
	}
}

// GatekeeperDecision is the input of propose_gatekeeper_decide.
type GatekeeperDecision struct {
	Gatekeeper string `json:"gatekeeper" jsonschema:"the name or the ID of the gatekeeper"`
	Decision   string `json:"decision" jsonschema:"apply: restrict the held devices; drop: remove the held causes" enum:"apply,drop"`
}

func (t *tools) proposeGatekeeperDecide(ctx context.Context, in GatekeeperDecision) ([]*raftv1.Operation, error) {
	if in.Decision != "apply" && in.Decision != "drop" {
		return nil, fmt.Errorf("the decision is apply or drop, not %q", in.Decision)
	}
	return t.proposeGatekeeperAction(in.Decision)(ctx, GatekeeperRef{Gatekeeper: in.Gatekeeper})
}

// ExemptInput is the input of propose_device_exempt.
type ExemptInput struct {
	Device string `json:"device" jsonschema:"the name or the ID of the device"`
	For    string `json:"for,omitempty" jsonschema:"the time of the exemption, for example 24h (default 24h, at most 7d)"`
	Reason string `json:"reason" jsonschema:"the reason (in the audit log)"`
}

func (t *tools) proposeDeviceExempt(ctx context.Context, in ExemptInput) ([]*raftv1.Operation, error) {
	d := admin.DefaultExemption
	if in.For != "" {
		x, err := admin.ParseDuration(in.For)
		if err != nil {
			return nil, err
		}
		d = x
	}
	o, err := t.b.ExemptDeviceOp(ctx, in.Device, d, in.Reason)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(o)}, nil
}

// DeviceRef is the input of propose_device_unexempt.
type DeviceRef struct {
	Device string `json:"device" jsonschema:"the name or the ID of the device"`
}

func (t *tools) proposeDeviceUnexempt(ctx context.Context, in DeviceRef) ([]*raftv1.Operation, error) {
	o, err := t.b.UnexemptDeviceOp(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(o)}, nil
}
