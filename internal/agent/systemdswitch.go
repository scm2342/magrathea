package agent

// The switch of the systemd installation (ADR-0066): the agent (the user magrathea) stops and starts the unit of
// Nebula and its path unit through systemd (D-Bus). A polkit rule permits only these two actions on these two units
// for the user magrathea (contrib/polkit/50-magrathea.rules). Both units have ConditionPathExists=!<dir>/disconnected,
// so that a boot does not start them while the device is disconnected.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// SystemdSwitcher stops and starts the unit Unit.
type SystemdSwitcher struct {
	Unit string
}

// pathUnit is the path unit of the service (magrathea-nebula.path): it starts the service when the configuration
// exists. It is off while the device is disconnected (else it starts the service again and again, P-13).
func (s SystemdSwitcher) pathUnit() string { return strings.TrimSuffix(s.Unit, ".service") + ".path" }

// StopNebula stops the path unit and the service, and waits until they are inactive.
func (s SystemdSwitcher) StopNebula(ctx context.Context) error {
	if err := s.call(ctx, s.pathUnit(), "StopUnit", "inactive", "failed"); err != nil {
		return err
	}
	return s.call(ctx, s.Unit, "StopUnit", "inactive", "failed")
}

// StartNebula starts the service and its path unit, and waits until they are active.
func (s SystemdSwitcher) StartNebula(ctx context.Context) error {
	if err := s.call(ctx, s.Unit, "StartUnit", "active"); err != nil {
		return err
	}
	return s.call(ctx, s.pathUnit(), "StartUnit", "active")
}

// StartWatch starts only the path unit: it starts the service when a new join writes the configuration ("Forget
// network": the state is deleted, plan 41 §2.2).
func (s SystemdSwitcher) StartWatch(ctx context.Context) error {
	return s.call(ctx, s.pathUnit(), "StartUnit", "active")
}

func (s SystemdSwitcher) call(ctx context.Context, unitName, method string, want ...string) error {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("systemd: the system bus: %w", err)
	}
	defer conn.Close()
	mgr := conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1")
	var job dbus.ObjectPath
	if err := mgr.CallWithContext(ctx, "org.freedesktop.systemd1.Manager."+method, 0, unitName, "replace").Store(&job); err != nil {
		return fmt.Errorf("systemd: %s %s: %w", method, unitName, err)
	}
	var unit dbus.ObjectPath
	if err := mgr.CallWithContext(ctx, "org.freedesktop.systemd1.Manager.LoadUnit", 0, unitName).Store(&unit); err != nil {
		return fmt.Errorf("systemd: %s: %w", unitName, err)
	}
	obj := conn.Object("org.freedesktop.systemd1", unit)
	for {
		v, err := obj.GetProperty("org.freedesktop.systemd1.Unit.ActiveState")
		if err != nil {
			return fmt.Errorf("systemd: the state of %s: %w", unitName, err)
		}
		state, _ := v.Value().(string)
		for _, w := range want {
			if state == w {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("systemd: %s is %s, not %v: %w", unitName, state, want, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}
