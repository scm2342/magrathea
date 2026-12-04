package mobile

import (
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// SetKillSwitch gives the switches of Android for the VPN of the app to the core (release 0.35, plan 28, question
// 311): "Always-on VPN" and "Block connections without VPN", as the app read them from its running VPN. The agent
// reports them in the posture report (information only, ADR-0014); a change makes the agent send the report soon.
func (c *Core) SetKillSwitch(alwaysOn, block bool) {
	v := &apiv1.AndroidVpn{AlwaysOn: alwaysOn, Lockdown: block}
	if old := c.vpnSwitches.Swap(v); proto.Equal(old, v) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.a != nil {
		c.a.ReportSoon()
	}
}
