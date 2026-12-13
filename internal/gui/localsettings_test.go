package gui

import (
	"context"
	"net/url"
	"strings"
	"testing"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

func (f *fake) localSettings() *localv1.GetSettingsResponse {
	return &localv1.GetSettingsResponse{Advanced: f.advanced, Settings: []*localv1.LocalSetting{
		{Key: "exit.local_network", Value: `"allow"`, Rule: "simple", Source: "network", Choices: []string{"allow", "block"},
			Doc: "the local network <b>with</b> an exit node"},
		{Key: "dns.search", Value: `["corp.example"]`, Rule: "advanced", Source: "user", Override: `["corp.example"]`, Applies: true},
		{Key: "exit.mode", Value: `"off"`, Rule: "locked", Source: "default"}}}
}

func (f *fake) LocalSettings(context.Context) (*localv1.GetSettingsResponse, error) {
	return f.localSettings(), nil
}

func (f *fake) SetLocalOverride(_ context.Context, key, value string, all bool) (*localv1.GetSettingsResponse, error) {
	if all {
		f.record("override reset all")
	} else {
		f.record("override " + key + " " + value)
	}
	return f.localSettings(), nil
}

func (f *fake) SetLocalAdvanced(_ context.Context, on bool) (*localv1.GetSettingsResponse, error) {
	f.advanced = on
	f.record("advanced " + onOff(on))
	return f.localSettings(), nil
}

// TestLocalSettings (plan 55 §6): the client settings of this device (magrathea settings, set, reset, advanced):
// the values with the rule and the source, the own values, and the advanced mode only after the warning.
func TestLocalSettings(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.req("GET", "/device/settings", nil, nil).Body.String()
	for _, want := range []string{"exit.local_network", "&lt;b&gt;with", "dns.search", "corp.example", "locked",
		`name="confirm"`, "Advanced mode: off"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	e.req("POST", "/device/settings", url.Values{"action": {"set"}, "key": {"exit.local_network"}, "value": {"block"}}, nil)
	if !e.f.called(`override exit.local_network "block"`) {
		t.Errorf("set: %q", e.f.calls)
	}
	e.req("POST", "/device/settings", url.Values{"action": {"set"}, "key": {"dns.search"}, "value": {"a.example, b.example"}}, nil)
	if !e.f.called(`override dns.search ["a.example","b.example"]`) {
		t.Errorf("set a list: %q", e.f.calls)
	}
	if loc := e.req("POST", "/device/settings", url.Values{"action": {"set"}, "key": {"no.such"}, "value": {"x"}}, nil).Header().Get("Location"); !strings.Contains(loc, "error") {
		t.Errorf("an unknown setting: %s", loc)
	}
	e.req("POST", "/device/settings", url.Values{"action": {"reset"}, "key": {"dns.search"}}, nil)
	if !e.f.called("override dns.search ") {
		t.Errorf("reset: %q", e.f.calls)
	}
	e.req("POST", "/device/settings", url.Values{"action": {"reset-all"}}, nil)
	if !e.f.called("override reset all") {
		t.Errorf("reset all: %q", e.f.calls)
	}
	if loc := e.req("POST", "/device/settings", url.Values{"action": {"advanced"}, "on": {"on"}}, nil).Header().Get("Location"); e.f.called("advanced on") ||
		!strings.Contains(loc, "error") {
		t.Errorf("the advanced mode without the confirmation: %s", loc)
	}
	e.req("POST", "/device/settings", url.Values{"action": {"advanced"}, "on": {"on"}, "confirm": {"on"}}, nil)
	if !e.f.called("advanced on") {
		t.Errorf("advanced on: %q", e.f.calls)
	}
	e.req("POST", "/device/settings", url.Values{"action": {"advanced"}, "on": {"off"}}, nil)
	if !e.f.called("advanced off") {
		t.Errorf("advanced off: %q", e.f.calls)
	}
	if body := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(body, `href="/device/settings"`) {
		t.Error("the page This device has no link to the settings")
	}
}
