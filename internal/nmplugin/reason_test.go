package nmplugin

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

// TestReason (ADR-0084): the reasons of logind and NetworkManager; each error and a person give "".
func TestReason(t *testing.T) {
	const ac, dev = dbus.ObjectPath("/ac/1"), dbus.ObjectPath("/dev/1")
	base := func() map[string]any {
		return map[string]any{
			"org.freedesktop.login1.Manager.PreparingForSleep":               false,
			"org.freedesktop.NetworkManager.State":                           uint32(70),
			"org.freedesktop.NetworkManager.NetworkingEnabled":               true,
			"org.freedesktop.NetworkManager.ActiveConnections":               []dbus.ObjectPath{"/ac/0", ac},
			"/ac/0 org.freedesktop.NetworkManager.Connection.Active.Uuid":    "other",
			"/ac/1 org.freedesktop.NetworkManager.Connection.Active.Uuid":    "uuid-1",
			"/ac/1 org.freedesktop.NetworkManager.Connection.Active.Devices": []dbus.ObjectPath{dev},
			"/dev/1 org.freedesktop.NetworkManager.Device.State":             uint32(100),
		}
	}
	get := func(m map[string]any) getProp {
		return func(_ context.Context, _ string, path dbus.ObjectPath, prop string) (any, error) {
			if v, ok := m[string(path)+" "+prop]; ok {
				return v, nil
			}
			if v, ok := m[prop]; ok && !strings.HasPrefix(string(path), "/ac/") && !strings.HasPrefix(string(path), "/dev/") {
				return v, nil
			}
			return nil, errors.New("no property " + prop)
		}
	}
	for _, tc := range []struct {
		name, key string
		value     any
		want      string
	}{
		{"a person", "", nil, ""},
		{"sleep", "org.freedesktop.login1.Manager.PreparingForSleep", true, "sleep"},
		{"asleep", "org.freedesktop.NetworkManager.State", uint32(10), "asleep"},
		{"networking off", "org.freedesktop.NetworkManager.NetworkingEnabled", false, "networking"},
		{"device deactivating", "/dev/1 org.freedesktop.NetworkManager.Device.State", uint32(110), "state 110"},
		{"device gone", "/dev/1 org.freedesktop.NetworkManager.Device.State", nil, ""},
		{"no logind", "org.freedesktop.login1.Manager.PreparingForSleep", nil, ""},
	} {
		m := base()
		if tc.key != "" {
			if tc.value == nil {
				delete(m, tc.key)
			} else {
				m[tc.key] = tc.value
			}
		}
		got := reason(get(m))(context.Background(), "uuid-1")
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := reason(get(base()))(context.Background(), ""); got != "" {
		t.Errorf("without a UUID: %q", got)
	}
}
