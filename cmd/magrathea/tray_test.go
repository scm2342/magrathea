//go:build !magrathea_agent

package main

import (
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
