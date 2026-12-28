package mobile

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"
)

// The fallback of the exit node (question 623, plan 72), the rule of gateway.Keeper on Linux: without the kill switch,
// the traffic and the names go directly when the exit node has no tunnel for exitFallBackAfter. They come back with the
// tunnel. The app makes a new TUN for each change, and a new TUN starts all tunnels again.
const (
	exitCheck         = 5 * time.Second
	exitFallBackAfter = 30 * time.Second
	exitProbe         = 30 * time.Second // the starts of the tunnel during the fallback (the battery)
)

// exitWatch is the state of one run of the VPN.
type exitWatch struct {
	exit      string    // the exit node that the times belong to
	downSince time.Time // zero: the tunnel is up
	probed    time.Time // the last start of the tunnel
}

// watchExit looks for the tunnel to the exit node until ctx ends.
func (c *Core) watchExit(ctx context.Context) {
	t := time.NewTicker(exitCheck)
	defer t.Stop()
	w := &exitWatch{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if c.neb.running() {
				c.exitStep(ctx, w, now)
			}
		}
	}
}

// exitStep looks one time and tells the app about a new VPN configuration. The change is under the lock of Restart: a
// restart with the configuration from before gets one more Changed. The call of the app is not under the lock (it
// calls Restart).
func (c *Core) exitStep(ctx context.Context, w *exitWatch, now time.Time) {
	c.mu.Lock()
	changed := ctx.Err() == nil && c.exitCompare(w, now) && c.reload()
	c.mu.Unlock()
	if changed {
		c.log.Info("the vpn configuration changed")
		c.p.Changed()
	}
}

// exitCompare sets the fallback and reports whether it changed.
func (c *Core) exitCompare(w *exitWatch, now time.Time) bool {
	ft := c.fullTunnel()
	if ft == nil {
		*w = exitWatch{}
		return c.setExitFallBack("")
	}
	if w.exit != ft.Exit {
		*w = exitWatch{exit: ft.Exit}
	}
	addr, err := netip.ParseAddr(ft.IP4)
	if err != nil {
		addr, _ = netip.ParseAddr(ft.IP6)
	}
	if c.exitTunnels.Up(addr) {
		w.downSince = time.Time{}
		return c.setExitFallBack("")
	}
	if w.downSince.IsZero() {
		w.downSince = now
	}
	fell := !c.exitBlocked(ft.KillSwitch) && now.Sub(w.downSince) >= exitFallBackAfter
	if !fell || now.Sub(w.probed) >= exitProbe {
		w.probed = now
		c.exitTunnels.Connect(addr)
	}
	if !fell {
		return c.setExitFallBack("")
	}
	return c.setExitFallBack(ft.Exit)
}

// exitBlocked reports whether the traffic must not go directly: the kill switch of the offer, or "Block connections
// without VPN" of Android (it would block the direct traffic).
func (c *Core) exitBlocked(killSwitch bool) bool {
	return killSwitch || c.vpnSwitches.Load().GetLockdown()
}

// fullTunnel is the exit node in use of the current generation; nil: none.
func (c *Core) fullTunnel() *gateway.FullTunnel {
	b, err := os.ReadFile(filepath.Join(c.dir, "current", gateway.FileName))
	if err != nil {
		return nil
	}
	f, err := gateway.Parse(b)
	if err != nil {
		return nil
	}
	return f.FullTunnel
}

// exitFallBack is the exit node whose traffic goes directly now; empty: none (the agent option ExitFallBack).
func (c *Core) exitFallBack() string {
	c.vpnMu.Lock()
	defer c.vpnMu.Unlock()
	return c.fellBack
}

func (c *Core) setExitFallBack(exit string) bool {
	c.vpnMu.Lock()
	old := c.fellBack
	c.fellBack = exit
	c.vpnMu.Unlock()
	switch {
	case old == exit:
		return false
	case exit != "":
		c.log.Warn("exit node not reachable: the traffic and the DNS go directly until it is reachable again (no kill "+
			"switch)", "exit", exit)
	default:
		c.log.Info("exit node: the end of the fallback", "exit", old)
	}
	return true
}
