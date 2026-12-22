package agent

// The host configuration of Magrathea in the scope network of the debug mode (question 535; plan 11 §3, "Diagnosis
// data"): what the agent configured, the underlay of the host and the overlaps of question 534.

import (
	"path/filepath"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/hostnet"
)

// hostNetwork returns the host configuration: the one of the platform (Android), or the current generation and the
// interfaces of this host.
func (a *Agent) hostNetwork() *hostnet.Report {
	if a.opt.HostNetwork != nil {
		if r := a.opt.HostNetwork(); r != nil {
			return r
		}
		return &hostnet.Report{Error: "the platform gave no host configuration"}
	}
	return hostnet.Collect(filepath.Dir(a.gens.CurrentPath("x")))
}

// routeOverlaps are the overlaps for the posture report: the route and the path, not the local network (it tells the
// place of the device).
func (a *Agent) routeOverlaps() []*apiv1.RouteOverlap {
	var out []*apiv1.RouteOverlap
	for _, w := range hostnet.Warnings(a.hostNetwork().Overlaps) {
		out = append(out, &apiv1.RouteOverlap{Route: w.Route, Path: w.Path})
	}
	return out
}

// localOverlaps are the overlaps for the local status, with the local network (at most hostnet.MaxWarnings).
func localOverlaps(r *hostnet.Report) []*apiv1.RouteOverlap {
	var out []*apiv1.RouteOverlap
	for _, o := range r.Overlaps {
		if len(out) == hostnet.MaxWarnings {
			break
		}
		out = append(out, &apiv1.RouteOverlap{Route: o.Route, Path: o.Path, Network: o.Network})
	}
	return out
}
