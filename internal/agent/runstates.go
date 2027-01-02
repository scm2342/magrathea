package agent

// The state of the WireGuard bridges and of the service proxies of this host in the posture (S-430, SR-2026-12-18):
// the supervisors write their files (package runstate); the agent reports the state of each bridge and each service
// of its bundle, and sends the posture again when a state changes.

import (
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/runstate"
	"github.com/scm2342/magrathea/internal/wgbridge"
)

// The kinds of RunState.
const (
	runKindBridge  = "wireguard-bridge"
	runKindService = "service"
)

// servicesStatusDir is the runtime directory of the unit magrathea-services (a variable for the tests).
var servicesStatusDir = "/run/magrathea-services"

// runStates returns the state of each bridge and each service of the current bundle (nil: none).
func (a *Agent) runStates() []*apiv1.RunState {
	b := a.currentBundle()
	if b == nil {
		return nil
	}
	now := a.opt.Now()
	var out []*apiv1.RunState
	if len(b.GetWireguardBridges()) > 0 {
		dir := a.opt.WGBridgeStatusDir
		if dir == "" {
			dir = wgbridge.StatusDir
		}
		for _, br := range b.GetWireguardBridges() {
			st, reason := runstate.State(dir, "magrathea-wgbridge", br.GetBridgeId(), now)
			r := &apiv1.RunState{Kind: runKindBridge, Id: br.GetBridgeId(), State: st, Reason: reason}
			if s, err := wgbridge.ReadStatus(dir, br.GetBridgeId()); err == nil {
				for _, p := range s.Peers {
					r.ContactMs = max(r.ContactMs, p.HandshakeMs)
				}
			}
			out = append(out, r)
		}
	}
	if len(b.GetServices()) > 0 {
		dir := a.opt.ServicesStatusDir
		if dir == "" {
			dir = servicesStatusDir
		}
		for _, s := range b.GetServices() {
			st, reason := runstate.State(dir, "magrathea-services", s.GetIdentityId(), now)
			out = append(out, &apiv1.RunState{Kind: runKindService, Id: s.GetIdentityId(), State: st, Reason: reason})
		}
	}
	return out
}

// runStatesKey is the content of the states that makes a new report: not the time of a contact.
func runStatesKey(rs []*apiv1.RunState) string {
	var b strings.Builder
	for _, r := range rs {
		b.WriteString(r.GetKind() + "/" + r.GetId() + "/" + r.GetState() + "/" + r.GetReason() + "\n")
	}
	return b.String()
}

// checkRunStates makes the next step send the posture when a state changed since the last report.
func (a *Agent) checkRunStates() {
	k := runStatesKey(a.runStates())
	if last, _ := a.reportedRuns.Load().(string); k != last {
		a.ReportSoon()
	}
}
