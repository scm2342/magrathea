package tray

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"slices"

	"github.com/godbus/dbus/v5"
	"github.com/scm2342/magrathea/internal/nmplugin"
)

const (
	nmName     = "org.freedesktop.NetworkManager"
	nmPath     = dbus.ObjectPath("/org/freedesktop/NetworkManager")
	nmSettings = dbus.ObjectPath("/org/freedesktop/NetworkManager/Settings")
)

// NMPluginFiles are the places of the .name file of the plugin (the packages; NixOS links it to /etc).
var NMPluginFiles = []string{
	"/usr/lib/NetworkManager/VPN/nm-magrathea-service.name",
	"/usr/lib64/NetworkManager/VPN/nm-magrathea-service.name",
	"/etc/NetworkManager/VPN/nm-magrathea-service.name",
}

// NMBus is NetworkManager on the system bus, for the profile of one user.
type NMBus struct {
	conn *dbus.Conn
	user string          // the login name: connection.permissions "user:<name>:"
	last dbus.ObjectPath // the path of the profile that Profile found last (TRAY-06: read it first)
}

// NewNMBus connects to the system bus.
func NewNMBus(user string) (*NMBus, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	return &NMBus{conn: conn, user: user}, nil
}

// Close closes the connection.
func (n *NMBus) Close() error { return n.conn.Close() }

func (n *NMBus) permission() string { return "user:" + n.user + ":" }

// Available: NetworkManager runs and the plugin is installed.
func (n *NMBus) Available(ctx context.Context) bool {
	var has bool
	if err := n.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, nmName).Store(&has); err != nil || !has {
		return false
	}
	for _, f := range NMPluginFiles {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

type nmSettingsMap = map[string]map[string]dbus.Variant

// Profile finds the profile of the plugin with the permissions of this user. It reads the profile of the last call
// first (TRAY-06): a laptop can have many saved connections.
func (n *NMBus) Profile(ctx context.Context) (NMProfile, bool, error) {
	if n.last != "" {
		if p, ok := n.profileAt(ctx, n.last); ok {
			return p, true, nil
		}
		n.last = ""
	}
	var paths []dbus.ObjectPath
	if err := n.conn.Object(nmName, nmSettings).CallWithContext(ctx, nmName+".Settings.ListConnections", 0).Store(&paths); err != nil {
		return NMProfile{}, false, err
	}
	for _, p := range paths {
		if prof, ok := n.profileAt(ctx, p); ok {
			n.last = p
			return prof, true, nil
		}
	}
	return NMProfile{}, false, nil
}

// profileAt reads the connection at the path: ok when it is a profile of the plugin for this user.
func (n *NMBus) profileAt(ctx context.Context, p dbus.ObjectPath) (NMProfile, bool) {
	var s nmSettingsMap
	if err := n.conn.Object(nmName, p).CallWithContext(ctx, nmName+".Settings.Connection.GetSettings", 0).Store(&s); err != nil {
		return NMProfile{}, false // a profile of another user, or gone
	}
	if t, _ := s["vpn"]["service-type"].Value().(string); t != nmplugin.ServiceType {
		return NMProfile{}, false
	}
	if perms, _ := s["connection"]["permissions"].Value().([]string); !slices.Contains(perms, n.permission()) {
		return NMProfile{}, false
	}
	uuid, _ := s["connection"]["uuid"].Value().(string)
	data, _ := s["vpn"]["data"].Value().(map[string]string)
	return NMProfile{Path: string(p), UUID: uuid, Network: data["network"], Disconnect: data["disconnect"]}, true
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Add adds the profile: type vpn, the plugin, the name of the network, the permissions of this user, no autoconnect.
func (n *NMBus) Add(ctx context.Context, network string) (NMProfile, error) {
	uuid := newUUID()
	s := nmSettingsMap{
		"connection": {
			"id":          dbus.MakeVariant("Magrathea " + network),
			"uuid":        dbus.MakeVariant(uuid),
			"type":        dbus.MakeVariant("vpn"),
			"autoconnect": dbus.MakeVariant(false),
			"permissions": dbus.MakeVariant([]string{n.permission()}),
		},
		"vpn": {
			"service-type": dbus.MakeVariant(nmplugin.ServiceType),
			"data":         dbus.MakeVariant(map[string]string{"network": network}),
		},
	}
	var path dbus.ObjectPath
	if err := n.conn.Object(nmName, nmSettings).CallWithContext(ctx, nmName+".Settings.AddConnection", 0, s).Store(&path); err != nil {
		return NMProfile{}, err
	}
	return NMProfile{Path: string(path), UUID: uuid, Network: network}, nil
}

// Remove deletes the profile.
func (n *NMBus) Remove(ctx context.Context, p NMProfile) error {
	return n.conn.Object(nmName, dbus.ObjectPath(p.Path)).CallWithContext(ctx, nmName+".Settings.Connection.Delete", 0).Err
}

// Active: an active connection of the profile in any state.
func (n *NMBus) Active(ctx context.Context, p NMProfile) (bool, error) {
	v, err := n.conn.Object(nmName, nmPath).GetProperty(nmName + ".ActiveConnections")
	if err != nil {
		return false, err
	}
	actives, _ := v.Value().([]dbus.ObjectPath)
	for _, a := range actives {
		c, err := n.conn.Object(nmName, a).GetProperty(nmName + ".Connection.Active.Connection")
		if err != nil {
			continue
		}
		if path, _ := c.Value().(dbus.ObjectPath); string(path) == p.Path {
			return true, nil
		}
	}
	return false, ctx.Err()
}

// Activate activates the profile (NetworkManager selects the device).
func (n *NMBus) Activate(ctx context.Context, p NMProfile) error {
	var active dbus.ObjectPath
	return n.conn.Object(nmName, nmPath).CallWithContext(ctx, nmName+".ActivateConnection", 0,
		dbus.ObjectPath(p.Path), dbus.ObjectPath("/"), dbus.ObjectPath("/")).Store(&active)
}

// SetDisconnect sets vpn.data disconnect of the profile (ADR-0084); switch removes the key (the default).
func (n *NMBus) SetDisconnect(ctx context.Context, p NMProfile, mode string) error {
	obj := n.conn.Object(nmName, dbus.ObjectPath(p.Path))
	var s nmSettingsMap
	if err := obj.CallWithContext(ctx, nmName+".Settings.Connection.GetSettings", 0).Store(&s); err != nil {
		return err
	}
	data, _ := s["vpn"]["data"].Value().(map[string]string)
	out := map[string]string{}
	for k, v := range data {
		out[k] = v
	}
	if mode == nmplugin.DisconnectIgnore {
		out["disconnect"] = mode
	} else {
		delete(out, "disconnect")
	}
	s["vpn"]["data"] = dbus.MakeVariant(out)
	// Only the sections that the tray made (Add): the other sections that GetSettings gives can have deprecated keys
	// that Update refuses; without them, NetworkManager uses its defaults, as for a new profile.
	return obj.CallWithContext(ctx, nmName+".Settings.Connection.Update", 0,
		nmSettingsMap{"connection": s["connection"], "vpn": s["vpn"]}).Err
}
