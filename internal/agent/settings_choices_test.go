package agent

import (
	"slices"
	"testing"
	"time"
)

// TestSettingChoices: the local API gives the values of a setting with a fixed set, so that a frontend (the Android
// app) shows a choice and not a text field; a list or a free value has no choices.
func TestSettingChoices(t *testing.T) {
	a := newAgent(t.TempDir(), time.Now)
	a.state = &State{}
	got := map[string][]string{}
	for _, s := range a.Settings().GetSettings() {
		got[s.GetKey()] = s.GetChoices()
	}
	for key, want := range map[string][]string{
		"dns.mode":         {"split", "full", "off"},
		"exit.kill_switch": {"default", "on", "off"},
		"log.level":        {"error", "warning", "info", "debug"},
		"punchy":           {"on", "off"},
		"routes.excluded":  nil,
		"tun.mtu":          nil,
		"exit.selection":   nil, // the offered exit nodes: the screen of the exit node
	} {
		if !slices.Equal(got[key], want) {
			t.Errorf("%s: choices %q, want %q", key, got[key], want)
		}
	}
}
