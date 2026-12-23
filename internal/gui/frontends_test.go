package gui

import (
	"bufio"
	"net/http"
	"os"
	"strings"
	"testing"
)

// frontendsColumn returns the column i (1: the web GUI, 2: the TUI, 3: MCP) of each line of the table of the
// frontends (cmd/magrathea/frontends.txt, plan 55 §2), with its command.
func frontendsColumn(t *testing.T, i int) map[string]string {
	t.Helper()
	f, err := os.Open("../../cmd/magrathea/frontends.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if cols := strings.Split(sc.Text(), "\t"); len(cols) == 4 && !strings.HasPrefix(cols[0], "#") {
			out[cols[0]] = strings.TrimSpace(cols[i])
		}
	}
	if err := sc.Err(); err != nil || len(out) == 0 {
		t.Fatalf("frontends.txt: %v, %d lines", err, len(out))
	}
	return out
}

// TestFrontendsTablePages (E-06, SR-2026-12-13): each page of the web GUI that the table of the frontends names
// exists: the name of a tab, or of another page, and its path answers.
func TestFrontendsTablePages(t *testing.T) {
	pages := map[string]string{
		// The pages of this device (pages.go) and the pages without a tab.
		"This device": "/device", "Device page": "/device", "Desktop": "/desktop", "Account": "/account",
		"Documents": "/documents", "Debug": "/debug", "Monitor": "/monitor", "Device grant page": "/device/grant",
		"Credentials page": "/credentials", "Log in": "/login", "Header": "/device", "WireGuard": "/wireguard",
		"Reports": "/reports",
		// The GUI of a device that did not join has only this page (Options.Onboard; join_test.go).
		"Join page": "",
	}
	for _, tab := range adminTabs {
		pages[tab.Name] = tab.Path
	}
	e := newEnv(t)
	e.login()
	for cmd, v := range frontendsColumn(t, 1) {
		if strings.HasPrefix(v, "no: ") || strings.HasPrefix(v, "partial: ") || v == "gap" {
			continue
		}
		name := v
		for _, sep := range []string{":", ";", " ("} {
			name, _, _ = strings.Cut(name, sep)
		}
		path, ok := pages[strings.TrimSpace(name)]
		if !ok {
			t.Errorf("%s: the web GUI has no page %q (%q)", cmd, name, v)
			continue
		}
		if path == "" {
			continue
		}
		if w := e.req("GET", path, nil, nil); w.Code == http.StatusNotFound {
			t.Errorf("%s: the page %q (%s) does not answer: %d", cmd, name, path, w.Code)
		}
	}
}
