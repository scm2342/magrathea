package nmplugin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
)

// The D-Bus names of the plugin (the .name file of the packages and the D-Bus policy: only root owns the name).
const (
	BusName = "org.freedesktop.NetworkManager.magrathea"
	Path    = dbus.ObjectPath("/org/freedesktop/NetworkManager/VPN/Plugin")
	Iface   = "org.freedesktop.NetworkManager.VPN.Plugin"
	// ServiceType is vpn.service-type of the profile.
	ServiceType = BusName
)

// errFailed is the D-Bus error of a refused or failed switch.
const errFailed = "org.freedesktop.NetworkManager.VPN.Error.LaunchFailed"

// IdleExit is the time until a plugin without a Connect ends.
var IdleExit = time.Minute

// busSignals sends the signals and keeps the property State.
type busSignals struct {
	conn  *dbus.Conn
	props *prop.Properties
	log   *slog.Logger
}

func (b *busSignals) emit(member string, args ...any) {
	if err := b.conn.Emit(Path, Iface+"."+member, args...); err != nil {
		b.log.Warn("D-Bus signal", "member", member, "error", err)
	}
}

func (b *busSignals) StateChanged(state uint32) {
	if b.props != nil {
		b.props.SetMust(Iface, "State", state)
	}
	b.emit("StateChanged", state)
}

func (b *busSignals) Config(c map[string]dbus.Variant) { b.emit("Config", c) }
func (b *busSignals) Failure(reason uint32)            { b.emit("Failure", reason) }

// object has the methods that NetworkManager calls.
type object struct {
	p   *Plugin
	log *slog.Logger
}

type settings = map[string]map[string]dbus.Variant

func (o *object) Connect(s settings) *dbus.Error {
	o.log.Info("Connect")
	if err := o.p.Connect(s); err != nil {
		o.log.Warn("Connect refused", "error", err)
		return dbus.NewError(errFailed, []any{err.Error()})
	}
	return nil
}

func (o *object) ConnectInteractive(s settings, _ map[string]dbus.Variant) *dbus.Error {
	return o.Connect(s)
}

// NeedSecrets: the plugin has no secrets (no key, no password).
func (o *object) NeedSecrets(_ settings) (string, *dbus.Error) { return "", nil }

func (o *object) Disconnect() *dbus.Error {
	o.log.Info("Disconnect")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := o.p.Disconnect(ctx); err != nil {
		return dbus.NewError(errFailed, []any{err.Error()})
	}
	return nil
}

// The methods for the helper programs of other plugins: Magrathea has none; the plugin ignores them.
func (o *object) SetConfig(map[string]dbus.Variant) *dbus.Error    { return nil }
func (o *object) SetIp4Config(map[string]dbus.Variant) *dbus.Error { return nil }
func (o *object) SetIp6Config(map[string]dbus.Variant) *dbus.Error { return nil }
func (o *object) NewSecrets(settings) *dbus.Error                  { return nil }
func (o *object) SetFailure(reason string) *dbus.Error {
	o.log.Warn("NetworkManager reports a failure", "reason", reason)
	return nil
}

var signals = []introspect.Signal{
	{Name: "StateChanged", Args: []introspect.Arg{{Name: "state", Type: "u"}}},
	{Name: "Config", Args: []introspect.Arg{{Name: "config", Type: "a{sv}"}}},
	{Name: "Ip4Config", Args: []introspect.Arg{{Name: "ip4config", Type: "a{sv}"}}},
	{Name: "Ip6Config", Args: []introspect.Arg{{Name: "ip6config", Type: "a{sv}"}}},
	{Name: "LoginBanner", Args: []introspect.Arg{{Name: "banner", Type: "s"}}},
	{Name: "Failure", Args: []introspect.Arg{{Name: "reason", Type: "u"}}},
	{Name: "SecretsRequired", Args: []introspect.Arg{{Name: "message", Type: "s"}, {Name: "secrets", Type: "as"}}},
}

// Serve exports the plugin on the system bus under name and runs it until the connection ends, the plugin is idle
// for IdleExit without a Connect, or ctx ends.
func Serve(ctx context.Context, conn *dbus.Conn, name string, dial func(ctx context.Context) (Agent, error), log *slog.Logger) error {
	sig := &busSignals{conn: conn, log: log}
	p := New(dial, sig, log)
	p.Why = SystemReason(conn) // ADR-0084: a deactivation by NetworkManager itself does not switch the agent
	p.Mode = SystemMode(conn)  // ADR-0084: the tray can change vpn.data disconnect while the connection runs
	obj := &object{p: p, log: log}
	if err := conn.Export(obj, Path, Iface); err != nil {
		return err
	}
	props, err := prop.Export(conn, Path, prop.Map{Iface: {
		"State": {Value: StateInit, Emit: prop.EmitTrue},
	}})
	if err != nil {
		return err
	}
	sig.props = props
	node := &introspect.Node{Name: string(Path), Interfaces: []introspect.Interface{introspect.IntrospectData,
		prop.IntrospectData, {Name: Iface, Methods: introspect.Methods(obj), Properties: props.Introspection(Iface),
			Signals: signals}}}
	if err := conn.Export(introspect.NewIntrospectable(node), Path, "org.freedesktop.DBus.Introspectable"); err != nil {
		return err
	}
	reply, err := conn.RequestName(name, dbus.NameFlagDoNotQueue)
	if err != nil {
		return err
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("nm-plugin: the name %s has another owner", name)
	}
	log.Info("started", "name", name)
	idle := time.NewTimer(IdleExit)
	defer idle.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.Done():
			// The name goes first: NetworkManager starts a new process for the next connection, and does not give it
			// to this one, which ends (the VM test nm-plugin: a Connect in this time was refused). The last signals go
			// out before the process ends.
			if _, err := conn.ReleaseName(name); err != nil {
				log.Warn("release the D-Bus name", "error", err)
			}
			time.Sleep(500 * time.Millisecond)
			return nil
		case <-idle.C:
			if p.State() == StateInit {
				log.Info("no connection: the plugin ends")
				return nil
			}
		case <-conn.Context().Done():
			return errors.New("nm-plugin: the system bus closed")
		}
	}
}
