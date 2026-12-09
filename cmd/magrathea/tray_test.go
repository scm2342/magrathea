//go:build !magrathea_agent

package main

import (
	"os"
	"strings"
	"testing"
)

// TestAutostartEntry (S-40, SR-2026-12-02): the program and the arguments of Exec= have the quotes of the Desktop
// Entry Specification, and the entry keeps the flags.
func TestAutostartEntry(t *testing.T) {
	e := autostartEntry("/home/a b/bin/magrathea", []string{"-browser=default", "-socket=/run/x y.sock"})
	want := `Exec="/home/a b/bin/magrathea" tray "-browser=default" "-socket=/run/x y.sock"` + "\n"
	if !strings.Contains(e, want) {
		t.Errorf("the entry:\n%s\nwant the line %s", e, want)
	}
	if got := desktopQuote(`a"b$c\d%e`); got != `"a\\"b\\$c\\\\d%%e"` {
		t.Errorf("the quote: %s", got)
	}
	if got := desktopQuote("/usr/bin/magrathea"); got != "/usr/bin/magrathea" {
		t.Errorf("a plain path: %s", got)
	}
}

// TestRemoveAutostart: `magrathea tray -remove-autostart` removes the entry of -install-autostart (Linux: the desktop
// entry; macOS: the LaunchAgent); without an entry it says so.
func TestRemoveAutostart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path, err := installAutostart(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, removed, err := removeAutostart()
	if err != nil || !removed || got != path {
		t.Fatalf("remove: %q %v %v (installed %q)", got, removed, err, path)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the entry stays: %v", err)
	}
	if _, removed, err := removeAutostart(); err != nil || removed {
		t.Errorf("a second remove: %v %v", removed, err)
	}
}

// TestTrayUsageText: the help names the menu item "Desktop settings…" and has no release numbers (no history in a
// user text).
func TestTrayUsageText(t *testing.T) {
	if strings.Contains(trayUsage, "release") || !strings.Contains(trayUsage, `"Desktop settings…"`) {
		t.Errorf("the help of magrathea tray:\n%s", trayUsage)
	}
}
