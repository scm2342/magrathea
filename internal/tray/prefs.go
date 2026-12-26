package tray

// The preferences of the tray (plan 37 §3.4): personal and local, in ~/.config/magrathea/tray.json (mode 0600), not
// the client settings of the cluster (those are for all users of a device).

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Prefs are the switches of the notifications; a missing key has the default of its event.
type Prefs struct {
	Notify map[string]bool `json:"notify,omitempty"`
	// NMDisconnect is what a disconnect in the network menu does (ADR-0084): switch (the default; also empty) or
	// ignore. The tray writes it into vpn.data of its profile of NetworkManager.
	NMDisconnect string `json:"nm_disconnect,omitempty"`
}

// On reports whether the notification of the event is on.
func (p Prefs) On(key string) bool {
	if v, ok := p.Notify[key]; ok {
		return v
	}
	for _, e := range Events {
		if e.Key == key {
			return e.Default
		}
	}
	return false
}

// PrefsPath is ~/.config/magrathea/tray.json (XDG_CONFIG_HOME when it is set).
func PrefsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "magrathea", "tray.json"), nil
}

// LoadPrefs reads the preferences; a missing file gives the defaults.
func LoadPrefs(path string) (Prefs, error) {
	var p Prefs
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	// The event confirm became network-access (release 0.55): a saved switch of confirm still applies, until the
	// next save writes network-access.
	if v, ok := p.Notify["confirm"]; ok {
		if _, set := p.Notify["network-access"]; !set {
			p.Notify["network-access"] = v
		}
	}
	return p, nil
}

// SavePrefs writes the preferences (mode 0600, the directory 0700), only the known events.
func SavePrefs(path string, p Prefs) error {
	clean := Prefs{Notify: map[string]bool{}}
	if p.NMDisconnect == "ignore" { // switch is the default: not written
		clean.NMDisconnect = p.NMDisconnect
	}
	for _, e := range Events {
		if v, ok := p.Notify[e.Key]; ok {
			clean.Notify[e.Key] = v
		}
	}
	b, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
