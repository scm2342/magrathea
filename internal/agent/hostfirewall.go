package agent

// The firewall of a gateway or an exit node in the posture (release 0.41, plan 54): magrathea nebula writes its
// status (gateway.StatusFile) next to its control socket; the agent reports it.

import (
	"path/filepath"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/gateway"
)

// hostFirewall returns the status of the gateway keeper; nil without a recent file, or for the mode managed without
// warnings (the normal case: nothing to show).
func (a *Agent) hostFirewall() *apiv1.HostFirewall {
	s, current, err := gateway.ReadStatus(filepath.Join(a.opt.NebulaRunDir, gateway.StatusFile), a.opt.Now())
	if err != nil || !current {
		return nil
	}
	if s.Mode == gateway.ModeManaged && len(s.Warnings) == 0 {
		return nil
	}
	return &apiv1.HostFirewall{Mode: s.Mode, Warnings: slices.Clone(s.Warnings)}
}

// exitFallBack is the exit node whose traffic goes directly now, because it has no tunnel and there is no kill switch
// (plan 72); empty: none. Android: from the core; else from the status of the gateway keeper.
func (a *Agent) exitFallBack() string {
	if a.opt.ExitFallBack != nil {
		return a.opt.ExitFallBack()
	}
	s, current, err := gateway.ReadStatus(filepath.Join(a.opt.NebulaRunDir, gateway.StatusFile), a.opt.Now())
	if err != nil || !current {
		return ""
	}
	return s.FallBack
}

func hostFirewallKey(f *apiv1.HostFirewall) string {
	if f == nil {
		return ""
	}
	return f.GetMode() + ":" + strings.Join(f.GetWarnings(), ",")
}

// checkHostFirewall makes the next step send the posture when the firewall status or the overlaps of the routes
// (question 535) changed since the last report.
func (a *Agent) checkHostFirewall() {
	k := postureKey(a.hostFirewall(), a.routeOverlaps())
	if last, _ := a.reportedFirewall.Load().(string); k != last {
		a.ReportSoon()
	}
}

// postureKey is the part of the posture that the agent checks at each step: the firewall and the overlaps.
func postureKey(f *apiv1.HostFirewall, overlaps []*apiv1.RouteOverlap) string {
	k := hostFirewallKey(f)
	for _, o := range overlaps {
		k += "|" + o.GetRoute() + ":" + o.GetPath()
	}
	return k
}
