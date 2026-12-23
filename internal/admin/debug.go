package admin

// The debug mode (release 0.17, plans/29): the debugger side.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// DebugSessions returns the devices with an open debug session.
func (c *Client) DebugSessions(ctx context.Context) ([]*apiv1.DebugSessionInfo, error) {
	var out []*apiv1.DebugSessionInfo
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListDebugSessions(ctx, connect.NewRequest(&apiv1.ListDebugSessionsRequest{}))
		if err == nil {
			out = resp.Msg.GetSessions()
		}
		return err
	})
	return out, err
}

// DebugQuery starts a query of the open debug session of a device and waits up to wait for the answer. origin is
// the client (an MCP server sets its name; empty: the CLI, the TUI, the web GUI).
func (c *Client) DebugQuery(ctx context.Context, device, scope, level, origin string, wait time.Duration) (*apiv1.GetDebugAnswerResponse, error) {
	var id string
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.StartDebugQuery(ctx, connect.NewRequest(&apiv1.StartDebugQueryRequest{Device: device, Scope: scope,
			Level: level, Origin: origin}))
		if err == nil {
			id = resp.Msg.GetQueryId()
		}
		return err
	}); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for delay := 200 * time.Millisecond; ; delay = min(2*delay, 2*time.Second) {
		var out *apiv1.GetDebugAnswerResponse
		if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
			resp, err := s.GetDebugAnswer(ctx, connect.NewRequest(&apiv1.GetDebugAnswerRequest{QueryId: id}))
			if err == nil {
				out = resp.Msg
			}
			return err
		}); err != nil {
			return nil, err
		}
		if out.GetDone() {
			return out, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no answer of the device in %s (query %s; is the device online?)", wait, id)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// SetDebugAllowed permits or forbids the debug sessions of the network (operation 55).
func (c *Client) SetDebugAllowed(ctx context.Context, on bool) (uint64, error) {
	return c.Submit(ctx, Op(&raftv1.SetDebugAllowed{Allowed: on}))
}

// SetPresence turns the view of the connected devices on or off (operation 58, plan 33).
func (c *Client) SetPresence(ctx context.Context, on bool) (uint64, error) {
	return c.Submit(ctx, Op(&raftv1.SetPresence{On: on}))
}

// SetDebugSession turns on (until > 0) or off the debug session of a device of a profile with debug_permitted
// (operation 54).
func (c *Client) SetDebugSession(ctx context.Context, deviceID string, until time.Time, scopes []string, mcp bool) (uint64, error) {
	o := &raftv1.SetDebugSession{DeviceId: deviceID, Scopes: scopes, Mcp: mcp}
	if !until.IsZero() {
		o.UntilMs = until.UnixMilli()
	}
	return c.Submit(ctx, Op(o))
}

// PresenceText describes whether the device is connected (release 0.19, plan 33): "online via n1, n2", "seen 3h
// ago", or "" (never seen, or the view is off, or no right to see it); then the last report (release 0.53, plan 65
// §3.4): "…, last report 5m ago".
func PresenceText(d *apiv1.Device, now time.Time) string {
	var out string
	switch {
	case d.GetDisconnectedMs() > 0: // ADR-0066: the user disconnected it; the agent is silent
		out = "disconnected by the user " + agoText(now.Sub(time.UnixMilli(d.GetDisconnectedMs()))) + " ago"
	case len(d.GetSeenVia()) > 0:
		out = "online via " + strings.Join(d.GetSeenVia(), ", ")
	case d.GetLastSeenMs() > 0:
		out = "seen " + agoText(now.Sub(time.UnixMilli(d.GetLastSeenMs()))) + " ago"
	}
	if ms := d.GetLastReportMs(); ms > 0 && out != "" {
		out += ", last report " + agoText(now.Sub(time.UnixMilli(ms))) + " ago"
	}
	return out
}

// agoText is a short rounded duration: 5m, 3h, 2d.
func agoText(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm", max(1, int(d.Minutes())))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// VersionsText describes the versions of the server nodes or of the agents (release 0.19, plan 33): "agents:
// 0.19.0 ×5, 0.18.0 ×2, unknown ×1". An empty version is "unknown" (no report; an agent before 0.19 reports it
// with its next status report).
func VersionsText(what string, vs []*apiv1.VersionCount) string {
	if len(vs) == 0 {
		return what + ": none"
	}
	var parts []string
	for _, v := range vs {
		name := v.GetVersion()
		if name == "" {
			name = "unknown"
		}
		parts = append(parts, fmt.Sprintf("%s ×%d", name, v.GetCount()))
	}
	return what + ": " + strings.Join(parts, ", ")
}

// KillSwitchText is the short text of a kill switch of Android that is not complete, for the device lists (release
// 0.35, plan 28, question 311): "off" (no "Always-on VPN") or "always-on, not blocking" (no "Block connections without
// VPN"). Empty: both switches on, or no report (not Android, or an app before 0.35). The device reports it itself
// (ADR-0014): information only.
func KillSwitchText(d *apiv1.Device) string {
	v := d.GetAndroidVpn()
	switch {
	case v == nil || v.GetAlwaysOn() && v.GetLockdown():
		return ""
	case !v.GetAlwaysOn():
		return "off"
	}
	return "always-on, not blocking"
}

// KillSwitchDetail describes both switches of Android (release 0.35, plan 28) for the details of a device.
func KillSwitchDetail(v *apiv1.AndroidVpn) string {
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	return "always-on VPN " + onOff(v.GetAlwaysOn()) + ", block connections without VPN " + onOff(v.GetLockdown()) +
		" (reported by the device)"
}

// WeakKeyText is the short text of a weaker protection of the keys of a device for the device lists (ADR-0062, S-66):
// "host key", "macOS keychain", "Windows DPAPI", "plain files", or "not reported" (an agent before release 0.31).
// Empty: the TPM, the Android Keystore, or a device without an agent (an unmanaged client). The device reports it
// itself.
func WeakKeyText(d *apiv1.Device) string {
	switch d.GetKeyProtection() {
	case "host":
		return "host key"
	case "keychain": // ADR-0080: the system keychain of macOS is not bound to the hardware
		return "macOS keychain"
	case "dpapi": // plan 52 §4: DPAPI of the machine scope, not bound to the hardware
		return "Windows DPAPI"
	case "none":
		return "plain files"
	case "unknown": // S-383: the device reported a value that the server does not know
		return "unknown"
	case "":
		if d.GetAgentVersion() != "" {
			return "not reported"
		}
	}
	return ""
}
