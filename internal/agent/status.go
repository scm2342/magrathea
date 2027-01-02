package agent

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/hostdns"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
)

// Status returns the status of this device (plans/20): the certificates of the current generation and the tunnels
// of the running Nebula. It is the data of `magrathea status`, for the members of the group of the agent socket.
func (a *Agent) Status() *localv1.GetStatusResponse {
	a.mu.RLock()
	out := &localv1.GetStatusResponse{DeviceId: a.state.DeviceID, DeviceName: a.state.DeviceName,
		NetworkName: a.state.NetworkName, DeviceState: a.state.DeviceState, NetworkFingerprint: a.state.Fingerprint}
	if labels.WaitsWithCode(a.state.DeviceState) { // plan 67 B11: the user tells the code to the admin later
		out.VerificationCode = a.state.VerificationCode
	}
	a.mu.RUnlock()
	// ADR-0066: the switch of the user.
	if st, off := a.disconnected(); off {
		out.DisconnectedMs, out.DisconnectedBy = st.SinceMs, st.By
	}
	out.DisconnectPermitted = a.opt.Switcher != nil && a.disconnectPermitted()
	out.AccessEndedMs, out.EndSession = a.accessMark(), a.endSession()        // plan 68 §4.6, S-550
	out.RenewFailedMs = a.renewFailedMs.Load()                                // S-556
	out.ServicesOffered, out.ServicesPublished = a.serviceCounts(a.opt.Now()) // plan 61 §8
	out.RouteOverlaps = localOverlaps(a.hostNetwork())                        // questions 534, 535
	if c := a.captureOf(); c != nil && c.Running() {                          // plan 75
		out.CaptureUntilMs = c.Status().UntilMs
	}
	// Release 0.35 (plan 47 §4.3): the documents of the bundle.
	cur := a.currentBundle()
	consent.SetDocuments(out, cur.GetDocuments())
	out.Restrictions = cur.GetRestrictions() // plan 79 §4.10: the causes of a restriction and the notices
	// Release 0.40 (plan 47 §6.1): a session of an admin under the debug grant (no name: the lock screen).
	a.mu.RLock()
	dst := a.state.Debug
	a.mu.RUnlock()
	a.debug.mu.Lock()
	out.DebugAdminUntilMs = adminUntil(dst, a.debug.admin, a.opt.Now().UnixMilli())
	if out.DebugAdminUntilMs != 0 { // plan 65 §5: the end by the user, and the start (a notice each day)
		out.DebugAdminNoUserEnd = dst.Grant != nil && dst.Grant.NoUserEnd
		out.DebugAdminStartMs = dst.AdminSeenMs // the local clock: the first sight of the session
	}
	a.debug.mu.Unlock()
	if dst.Grant != nil {
		out.DebugGrantEndMs = dst.Grant.EndMs
	}
	out.ReportReads = a.currentReportReads()
	out.Dns = &localv1.LocalDNS{Mode: zone.ModeOff, Reason: "no dns.json in the current generation"}
	if f := a.dnsCurrent(); f != nil {
		out.Dns.Mode, out.Dns.Reason = f.Mode, f.Reason
		if f.Active() && a.opt.NoStub { // the platform answers (Android)
			out.Dns.Zone, out.Dns.Names = f.Zone, uint32(len(f.Records))
		} else if f.Active() {
			z, names, listen, err := a.stub.Status()
			out.Dns.Zone, out.Dns.Names, out.Dns.Listen = z, uint32(names), listen
			if err != nil {
				out.Dns.Error = err.Error()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			// S-370: on OpenBSD and FreeBSD the status of the keeper of magrathea nebula (the agent runs no program).
			out.Dns.Resolved, out.Dns.ResolvedDetail = hostdns.CheckStatus(ctx, f, a.opt.NebulaRunDir)
			cancel()
		}
	}
	b := a.currentBundle()
	out.Exit = exitStatus(b, a.exitSelection(b))
	if m := a.hostFirewall().GetMode(); m != "" && m != gateway.ModeManaged {
		out.Exit.FirewallMode = m // S-248: with off, Magrathea does not enforce the kill switch
	}
	out.Exit.FallBack = out.Exit.Active != "" && a.exitFallBack() == out.Exit.Active
	out.CustomSettings = a.customSettings(b)
	out.ManifestConfirmedMs = a.state.ManifestConfirmedMs
	out.Updates = devfeature.Lacking(b)
	a.mu.RLock()
	out.UpdateRefused = a.state.UpdateRefused
	out.RenewalRefused, out.ConfirmDueMs, out.UserDevice = a.state.RenewalRefused, a.state.ConfirmDueMs, a.state.UserDevice
	out.ConfirmLimitMs, out.ConfirmLayer, out.OwnerLogin = a.state.ConfirmLimitMs, a.state.ConfirmLayer, a.state.OwnerLogin
	out.RefusedReason, out.RefusedMs = a.state.RefusedReason, a.state.RefusedMs
	out.ConfigFailed = a.state.FailedConfigHash != "" // release 0.29
	a.mu.RUnlock()
	host, _ := os.ReadFile(a.path("current", "host.crt"))
	for _, kind := range []string{"operational", "bootstrap"} {
		pemBytes, err := os.ReadFile(a.path("current", kind+".crt"))
		if err != nil || len(pemBytes) == 0 {
			continue
		}
		c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
		if err != nil {
			continue
		}
		lc := &localv1.LocalCertificate{Kind: kind, NotAfterMs: c.NotAfter().UnixMilli(),
			InUse: len(host) > 0 && bytes.Equal(host, pemBytes)}
		for _, n := range c.Networks() {
			lc.Addresses = append(lc.Addresses, n.Addr().String())
		}
		out.Certificates = append(out.Certificates, lc)
	}
	tunnels, err := a.nebula.Hostmap()
	if err != nil {
		out.NebulaError = err.Error()
		return out
	}
	out.NebulaRunning = true
	nodes := map[string]string{} // the names of the server nodes (their certificates have the node ID)
	a.mu.RLock()
	if a.chain != nil {
		for _, n := range a.chain.Current().GetNodes() {
			nodes[n.GetId()] = n.GetName()
		}
	}
	a.mu.RUnlock()
	out.Tunnels = LocalTunnels(tunnels, nodes)
	return out
}

func (l *localService) GetStatus(ctx context.Context, _ *connect.Request[localv1.GetStatusRequest]) (*connect.Response[localv1.GetStatusResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	st := l.a.withSwitchRight(ctx, l.a.Status())
	if c, ok := ctx.Value(callerKey{}).(caller); ok && (l.a.privileged(c.localUser) || l.a.joinedBy(c.localUser)) {
		st.Connects = l.a.connects()
	}
	return connect.NewResponse(st), nil
}

// connects are the new tunnels of this host from the file of magrathea nebula (plan 65 §2; none without the file).
// A server node is shown with its name, not its ID.
func (a *Agent) connects() []*localv1.LocalConnect { return a.LocalConnectsOf(a.rawConnects()) }

// rawConnects are the new tunnels of the recorder (Options.Connects, else the file of magrathea nebula).
func (a *Agent) rawConnects() []connstat.Connect {
	if a.opt.Connects != nil {
		return a.opt.Connects()
	}
	if a.opt.NebulaRunDir == "" {
		return nil
	}
	cs, _, err := connstat.ReadFile(filepath.Join(a.opt.NebulaRunDir, connstat.FileName))
	if err != nil {
		return nil
	}
	return cs
}

// LocalConnectsOf are the new tunnels for the frontends, with the names of the server nodes of the manifest (the
// Android core: from its own recorder).
func (a *Agent) LocalConnectsOf(cs []connstat.Connect) []*localv1.LocalConnect {
	nodes := map[string]string{}
	a.mu.RLock()
	if a.chain != nil {
		for _, n := range a.chain.Current().GetNodes() {
			nodes[n.GetId()] = n.GetName()
		}
	}
	a.mu.RUnlock()
	return LocalConnects(cs, nodes)
}

// LocalConnects are the new tunnels for the frontends; nodes maps the ID of a server node to its name.
func LocalConnects(cs []connstat.Connect, nodes map[string]string) []*localv1.LocalConnect {
	out := make([]*localv1.LocalConnect, 0, len(cs))
	for _, c := range cs {
		name := c.Name
		if nodes[name] != "" {
			name = nodes[name]
		}
		out = append(out, &localv1.LocalConnect{TimeMs: c.TimeMs, Peer: c.Peer, Name: name, DurationMs: c.DurationMs,
			Path: c.Path, Remote: c.Remote, Tries: uint32(max(c.Tries, 0)), OldAddress: c.OldAddress, Cause: c.Cause})
	}
	return out
}

// noteUpdate records whether the server nodes refused a renewal because this agent lacks an enabled device feature
// (FailedPrecondition, "update necessary"), and clears it after a renewal.
func (a *Agent) noteUpdate(err error) {
	a.noteIdle(err)
	msg := ""
	switch {
	case err == nil:
	case connect.CodeOf(err) == connect.CodeFailedPrecondition && strings.Contains(err.Error(), "update necessary"):
		msg = err.Error()
		if ce := new(connect.Error); errors.As(err, &ce) {
			msg = ce.Message()
		}
	default:
		return // another error: the last result stays
	}
	a.mu.Lock()
	changed := a.state.UpdateRefused != msg
	a.state.UpdateRefused = msg
	a.mu.Unlock()
	if !changed {
		return
	}
	if msg != "" {
		a.log.Warn("update necessary: the server nodes refuse a certificate for this agent", "reason", msg)
	}
	if err := a.saveState(); err != nil {
		a.log.Warn("agent state", "error", err)
	}
}

// LocalTunnels are the tunnels for the frontends (plan 34, level 1): the peer, its addresses, and the path: direct,
// through a relay (the names of the relays from their own tunnels), or none yet. nodes maps the ID of a server node
// (the name in its certificate) to its name.
func LocalTunnels(tunnels []nebulactl.Tunnel, nodes map[string]string) []*localv1.LocalTunnel {
	names := map[string]string{}
	for _, t := range tunnels {
		n := t.Name()
		if nodes[n] != "" {
			n = nodes[n]
		}
		for _, a := range t.VpnAddrs {
			if n != "" {
				names[a] = n
			}
		}
	}
	var out []*localv1.LocalTunnel
	for _, t := range tunnels {
		name := t.Name()
		if nodes[name] != "" {
			name = nodes[name] // a server node: its name, not its ID
		}
		// No RelayedPeers: a device is never a relay (only server nodes are), so the relay entries of Nebula on a
		// tunnel of a device (RelaysThroughMe) are old ones that Nebula did not remove (the bug report of 2026-12-25).
		lt := &localv1.LocalTunnel{Name: name, OverlayAddresses: t.VpnAddrs, Path: t.Path(),
			ServerNode: nodes[t.Name()] != ""}
		if t.Direct() {
			ap, _ := netip.ParseAddrPort(t.CurrentRemote)
			lt.UnderlayAddress = ap.String()
		}
		for _, r := range t.RelaysToMe {
			if t.Path() != nebulactl.PathRelay {
				break // a direct tunnel keeps its old relay in Nebula: not "via" (bug report of 2026-12-02)
			}
			if n := names[r]; n != "" {
				r = n
			}
			lt.Relays = append(lt.Relays, r)
		}
		out = append(out, lt)
	}
	return out
}

// localPaths are the paths of the tunnels for the report to the node (release 0.25, plan 34, ADR-0056): the peer and
// the relays by their overlay addresses; no underlay addresses, no counters.
func (a *Agent) localPaths() []*apiv1.LocalPath {
	tunnels, err := a.nebula.Hostmap()
	if err != nil {
		return nil
	}
	var out []*apiv1.LocalPath
	for _, t := range tunnels {
		if p := t.Path(); p != nebulactl.PathNone && len(t.VpnAddrs) > 0 {
			lp := &apiv1.LocalPath{Peer: t.VpnAddrs[0], Kind: p}
			if p == nebulactl.PathRelay {
				lp.Relays = t.RelaysToMe // a direct tunnel can keep its old relay in Nebula: not reported
			}
			out = append(out, lp)
		}
	}
	return out
}

// noteIdle keeps the refusal of the idle limit or the confirmation limit (release 0.28, plan 35): the status shows it
// until a renewal works (after a login of the owner on the device, or the confirmation of an admin).
func (a *Agent) noteIdle(err error) {
	msg := ""
	switch {
	case err == nil:
	case connect.CodeOf(err) == connect.CodeFailedPrecondition:
		msg = err.Error()
		if ce := new(connect.Error); errors.As(err, &ce) {
			msg = ce.Message()
		}
		if refusedReason(msg) == "" { // plan 68 §4.5: also access-ending and access-ended
			return
		}
	default:
		return
	}
	a.mu.Lock()
	changed := a.state.RenewalRefused != msg
	a.state.RenewalRefused, a.state.RefusedReason = msg, refusedReason(msg)
	// Plan 68 §4.6: the time of the last refusal (the agent asks again after refusalRetry).
	if msg != "" {
		now := time.Now
		if a.opt.Now != nil {
			now = a.opt.Now
		}
		a.state.RefusedMs, changed = now().UnixMilli(), true
	} else {
		a.state.RefusedMs = 0
	}
	a.mu.Unlock()
	if !changed {
		return
	}
	if msg != "" {
		a.log.Warn("the server nodes refuse the renewal", "reason", msg)
	}
	if err := a.saveState(); err != nil {
		a.log.Warn("agent state", "error", err)
	}
}
