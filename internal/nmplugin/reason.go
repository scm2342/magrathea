package nmplugin

// The reason of a deactivation (ADR-0084): the D-Bus call Disconnect has no argument, so the plugin asks logind and
// NetworkManager at the time of the call. The questions do not depend on the order of the signals: logind keeps
// PreparingForSleep true from PrepareForSleep(true) until the wake (NetworkManager holds a delay lock and deactivates
// in this time), and NetworkManager sets the state of the base device before it deactivates the VPN that depends on
// it. Each error gives "" (not known): the plugin then switches the agent as before.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// The D-Bus names that the plugin reads.
const (
	login1Dest               = "org.freedesktop.login1"
	login1Path               = dbus.ObjectPath("/org/freedesktop/login1")
	nmDest                   = "org.freedesktop.NetworkManager"
	nmPath                   = dbus.ObjectPath("/org/freedesktop/NetworkManager")
	nmStateAsleep     uint32 = 10  // NM_STATE_ASLEEP
	nmDeviceActivated uint32 = 100 // NM_DEVICE_STATE_ACTIVATED
)

// getProp reads a property of an object on the system bus.
type getProp func(ctx context.Context, dest string, path dbus.ObjectPath, prop string) (any, error)

// busProp is getProp on a connection.
func busProp(conn *dbus.Conn) getProp {
	return func(ctx context.Context, dest string, path dbus.ObjectPath, prop string) (any, error) {
		i := strings.LastIndex(prop, ".")
		var v dbus.Variant
		err := conn.Object(dest, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, prop[:i],
			prop[i+1:]).Store(&v)
		return v.Value(), err
	}
}

// SystemReason is Plugin.Why on the system bus.
func SystemReason(conn *dbus.Conn) func(ctx context.Context, uuid string) string {
	return reason(busProp(conn))
}

// reason is the reason why NetworkManager deactivates the profile with the UUID itself ("": a person or not known).
func reason(get getProp) func(ctx context.Context, uuid string) string {
	return func(ctx context.Context, uuid string) string {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if v, err := get(ctx, login1Dest, login1Path, "org.freedesktop.login1.Manager.PreparingForSleep"); err == nil &&
			v == true {
			return "the system prepares for sleep"
		}
		if v, err := get(ctx, nmDest, nmPath, "org.freedesktop.NetworkManager.State"); err == nil && v == nmStateAsleep {
			return "NetworkManager is asleep"
		}
		if v, err := get(ctx, nmDest, nmPath, "org.freedesktop.NetworkManager.NetworkingEnabled"); err == nil && v == false {
			return "the networking of NetworkManager is off"
		}
		if uuid == "" {
			return ""
		}
		v, err := get(ctx, nmDest, nmPath, "org.freedesktop.NetworkManager.ActiveConnections")
		active, _ := v.([]dbus.ObjectPath)
		if err != nil {
			return ""
		}
		for _, ac := range active {
			u, err := get(ctx, nmDest, ac, "org.freedesktop.NetworkManager.Connection.Active.Uuid")
			if err != nil || u != uuid {
				continue
			}
			d, err := get(ctx, nmDest, ac, "org.freedesktop.NetworkManager.Connection.Active.Devices")
			devices, _ := d.([]dbus.ObjectPath)
			if err != nil || len(devices) == 0 {
				return ""
			}
			st, err := get(ctx, nmDest, devices[0], "org.freedesktop.NetworkManager.Device.State")
			if s, ok := st.(uint32); err == nil && ok && s != nmDeviceActivated {
				return fmt.Sprintf("the device of the base connection is not active (state %d)", s)
			}
			return ""
		}
		return ""
	}
}

// SystemMode is Plugin.Mode on the system bus: vpn.data disconnect of the connection with the UUID (switch when the
// key is not there; "" when the question fails).
func SystemMode(conn *dbus.Conn) func(ctx context.Context, uuid string) string {
	return func(ctx context.Context, uuid string) string {
		if uuid == "" {
			return ""
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var path dbus.ObjectPath
		if err := conn.Object(nmDest, "/org/freedesktop/NetworkManager/Settings").CallWithContext(ctx,
			nmDest+".Settings.GetConnectionByUuid", 0, uuid).Store(&path); err != nil {
			return ""
		}
		var s map[string]map[string]dbus.Variant
		if err := conn.Object(nmDest, path).CallWithContext(ctx, nmDest+".Settings.Connection.GetSettings", 0).
			Store(&s); err != nil {
			return ""
		}
		data, _ := s["vpn"]["data"].Value().(map[string]string)
		if data["disconnect"] == DisconnectIgnore {
			return DisconnectIgnore
		}
		return DisconnectSwitch
	}
}
