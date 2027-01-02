package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

var testCommands = []Command{
	{Path: "admin user create", Area: "admin user", Synopsis: "user create -login <login> [-name <display name>]",
		Words: []string{"admin", "-socket", "/s", "user", "create"},
		Flags: []Flag{{Name: "login", Usage: "the login"}, {Name: "name", Usage: "the display name"}}},
	{Path: "admin user list", Area: "admin user", Synopsis: "user list [-removed]", Read: true,
		Words: []string{"admin", "user", "list"}, Flags: []Flag{{Name: "removed", Usage: "also the removed users",
			Default: "false", Bool: true}}},
	{Path: "admin device suspend", Area: "admin device", Synopsis: "device suspend|activate|revoke <name>",
		Words: []string{"admin", "device", "suspend"}},
}

// TestPaletteOrder: the commands whose own words match the filter come before the commands that match only in the
// synopsis: "group create" and Enter open the form of "admin group create", not of "admin gatekeeper create -group".
func TestPaletteOrder(t *testing.T) {
	m := loggedIn(t, adminFake(t))
	m.o.Commands = []Command{
		{Path: "admin gatekeeper create", Area: "admin gatekeeper", Synopsis: "gatekeeper create -name <n> -group <g>"},
		{Path: "admin groups-old create", Area: "admin groups-old"},
		{Path: "admin group create", Area: "admin group", Synopsis: "group create <name>"},
	}
	keys(t, m, ":", "group create")
	var got []string
	for _, c := range m.commands() {
		got = append(got, c.Path)
	}
	if want := "admin group create|admin groups-old create|admin gatekeeper create"; strings.Join(got, "|") != want {
		t.Fatalf("the order: %q", got)
	}
	keys(t, m, "enter")
	wantScreen(t, m, "magrathea admin group create")
}

// TestCommandPalette (plan 55 §4): the key : opens the palette; the words filter it; a read runs in the TUI with the
// flags and the arguments of its form and shows its output (cleaned of control characters); a change runs in the
// terminal with its command line; the selected user of a list is the first argument.
func TestCommandPalette(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	m.o.Commands = testCommands
	var reads, execs [][]string
	m.o.RunRead = func(_ context.Context, argv []string) (string, int) {
		reads = append(reads, argv)
		return "alice  active\x1b[31m\nbob  disabled\n", 0
	}
	m.o.Exec = func(argv []string, done func(error) tea.Msg) tea.Cmd {
		execs = append(execs, argv)
		return func() tea.Msg { return done(errors.New("exit status 3")) }
	}
	keys(t, m, ":")
	wantScreen(t, m, "Commands", "3 of 3", "admin user create", "admin device suspend")
	keys(t, m, "user list")
	wantScreen(t, m, "1 of 3", "a read: the TUI shows its output")
	keys(t, m, "enter")
	wantScreen(t, m, "magrathea admin user list", "-removed: [ ]")
	keys(t, m, "tab", " ")
	wantScreen(t, m, "-removed: [x]", "also the removed users", "magrathea admin user list -removed=true")
	keys(t, m, "enter")
	if len(reads) != 1 || strings.Join(reads[0], " ") != "admin user list -removed=true" {
		t.Fatalf("reads: %q", reads)
	}
	wantScreen(t, m, "alice  active", "bob  disabled")
	if strings.Contains(m.view(), "\x1b[31m") {
		t.Fatal("the output has a control sequence of the node")
	}
	keys(t, m, "esc")
	dontWantScreen(t, m, "bob  disabled")

	// A change: the terminal, with the flags before the arguments; the selected user is the argument.
	keys(t, m, "3") // Users
	keys(t, m, ":", "create", "enter")
	wantScreen(t, m, "Arguments: alice") // the selected user
	keys(t, m, "ctrl+u", "tab", "carol", "tab", "Carol Smith", "enter")
	if len(execs) != 1 || strings.Join(execs[0], "|") != "admin|-socket|/s|user|create|-login=carol|-name=Carol Smith" {
		t.Fatalf("execs: %q", execs)
	}
	wantScreen(t, m, "user create -login=carol -name=Carol Smith: exit status 3")
	keys(t, m, ":", "suspend", "enter")
	if !strings.Contains(screen(m), "Arguments: ") {
		t.Fatal("no form")
	}
	keys(t, m, "enter")
	if got := strings.Join(execs[1], " "); !strings.HasPrefix(got, "admin device suspend") {
		t.Fatalf("suspend: %q", got)
	}
}

func TestSplitArgs(t *testing.T) {
	for in, want := range map[string]string{`a b`: "a|b", ` "x y" z `: "x y|z", `'it''s'`: "its", ``: ""} {
		got, err := splitArgs(in)
		if err != nil || strings.Join(got, "|") != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := splitArgs(`"open`); err == nil {
		t.Error("an open quote")
	}
}
