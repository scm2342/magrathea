package agent

// The firewall of a gateway or an exit node in the posture (release 0.41, plan 54): magrathea nebula writes its
// status (gateway.StatusFile) next to its control socket; the agent reports it.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/gateway"
)

// hostFirewallMaxAge: an older status is not reported (magrathea nebula writes it each 10 s; it stopped).
const hostFirewallMaxAge = 2 * time.Minute

// hostFirewall returns the status of the gateway keeper; nil without a recent file, or for the mode managed without
// warnings (the normal case: nothing to show).
func (a *Agent) hostFirewall() *apiv1.HostFirewall {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(a.opt.NebulaSocket), gateway.StatusFile))
	if err != nil {
		return nil
	}
	var s gateway.Status
	if json.Unmarshal(b, &s) != nil || a.opt.Now().Sub(s.Time) > hostFirewallMaxAge {
		return nil
	}
	if s.Mode == gateway.ModeManaged && len(s.Warnings) == 0 {
		return nil
	}
	return &apiv1.HostFirewall{Mode: s.Mode, Warnings: slices.Clone(s.Warnings)}
}

func hostFirewallKey(f *apiv1.HostFirewall) string {
	if f == nil {
		return ""
	}
	return f.GetMode() + ":" + strings.Join(f.GetWarnings(), ",")
}

// checkHostFirewall makes the next step send the posture when the firewall status changed since the last report.
func (a *Agent) checkHostFirewall() {
	k := hostFirewallKey(a.hostFirewall())
	if last, _ := a.reportedFirewall.Load().(string); k != last {
		a.ReportSoon()
	}
}
