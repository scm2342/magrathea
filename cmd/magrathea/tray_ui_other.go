//go:build !darwin && !windows && !magrathea_agent

package main

import (
	"context"
	"io"
	"os/user"
	"time"

	"github.com/scm2342/magrathea/internal/tray"
)

// runUI runs the tray with the icon of the desktop through D-Bus (StatusNotifierItem, ADR-0061).
func (t *trayApp) runUI(ctx context.Context, actions chan tray.Action, o tray.Options) error {
	bus, err := tray.NewBus(func(a tray.Action) { actions <- a })
	if err != nil && bus == nil {
		return err
	}
	if err != nil { // no StatusNotifierWatcher: only the notifications
		t.log.Warn("no tray of the desktop (GNOME: the AppIndicator extension); only the notifications operate", "error", err)
	}
	defer bus.Close()
	feed := tray.NewStatusFeed() // TRAY-06: the profile sync uses the status of the loop
	o.OnStatus = feed.Send
	t.syncProfile(ctx, bus, feed)
	return tray.Run(ctx, t, bus, actions, o)
}

// syncProfile starts the profile of NetworkManager (release 0.36, ADR-0072): the tray adds it for this user and keeps
// it equal to the state of the agent. Without the system bus or NetworkManager, nothing happens.
func (t *trayApp) syncProfile(ctx context.Context, bus *tray.Bus, feed *tray.StatusFeed) {
	u, err := user.Current()
	if err != nil {
		return
	}
	nm, err := tray.NewNMBus(u.Username)
	if err != nil {
		t.log.Info("no system bus: no profile of NetworkManager", "error", err)
		return
	}
	state, err := tray.NMStatePath()
	if err != nil {
		nm.Close()
		return
	}
	s := &tray.ProfileSync{NM: nm, State: state, Status: t.Status, Log: t.log, Settle: 3 * time.Second,
		Disconnect: t.menuMode, // ADR-0084
		Pause:      30 * time.Second, Notify: func(n tray.Notification) {
			t.mu.Lock()
			on := t.prefs.On("connection")
			t.mu.Unlock()
			if on && bus != nil {
				if err := bus.Notify(n); err != nil {
					t.log.Info("notification", "error", err)
				}
			}
		}}
	go func() {
		defer nm.Close()
		// Plan 67 B17: a sync step also after 15 s without a new status (local calls only), so that a disconnect in
		// the network menu that the agent refused comes back soon also when NetworkManager sends no state signal.
		tray.RunProfileSync(ctx, s, feed.C(), 15*time.Second)
	}()
}

// trayLogOutput is the output of the log of the tray: the standard error output.
func trayLogOutput(stderr io.Writer) io.Writer { return stderr }
