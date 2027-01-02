//go:build !magrathea_agent

package main

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTUICatalog (plan 55 §4): the palette has each command whose TUI column in frontends.txt names the palette, with
// its flags (a bool flag as a switch) and the flags of its groups; the commands of the host are not in it; the
// synopsis comes from the usage text; a read runs in the TUI.
func TestTUICatalog(t *testing.T) {
	cat := tuiCatalog("/home/x/.local/share/magrathea", "/run/s.sock")
	by := map[string]int{}
	for i, c := range cat {
		by[c.Path] = i
	}
	c, ok := by["admin user create"]
	if !ok {
		t.Fatal("no admin user create")
	}
	uc := cat[c]
	if strings.Join(uc.Words, " ") != "admin -socket /run/s.sock -dir /home/x/.local/share/magrathea user create" || uc.Area != "admin user" || uc.Read ||
		!strings.HasPrefix(uc.Synopsis, "user create -login <login>") {
		t.Fatalf("admin user create: %+v", uc)
	}
	var login bool
	for _, f := range uc.Flags {
		login = login || f.Name == "login" && !f.Bool
	}
	if !login {
		t.Fatalf("flags: %+v", uc.Flags)
	}
	ul := cat[by["admin user list"]]
	if !ul.Read || len(ul.Flags) != 1 || !ul.Flags[0].Bool || ul.Flags[0].Name != "removed" {
		t.Fatalf("admin user list: %+v", ul)
	}
	if s := cat[by["admin device suspend"]].Synopsis; !strings.HasPrefix(s, "device suspend|activate|revoke <name>") {
		t.Fatalf("the synopsis of suspend: %q", s)
	}
	for _, host := range []string{"install", "up", "tui", "mcp", "monitor serve", "server init", "k8s operator", "k8s proxy"} {
		if _, ok := by[host]; ok {
			t.Errorf("the host command %q is in the palette", host)
		}
	}
	f, err := os.Open("frontends.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) == 4 && strings.HasPrefix(cols[2], "Commands") {
			if _, ok := by[cols[0]]; !ok {
				t.Errorf("frontends.txt names the palette for %q, but it is not in it", cols[0])
			}
		}
		if len(cols) == 4 && strings.HasPrefix(cols[2], "no: ") { // S-682
			if _, ok := by[cols[0]]; ok {
				t.Errorf("frontends.txt says that the TUI does not have %q, but it is in the palette", cols[0])
			}
		}
	}
}

// TestTUIRunRead: a read of the palette runs in the process and returns the output and the exit code.
func TestTUIRunRead(t *testing.T) {
	out, code := tuiRunRead(t.Context(), []string{"version"})
	if code != 0 || !strings.Contains(out, "magrathea") {
		t.Fatalf("version: %d %q", code, out)
	}
	if _, code := tuiRunRead(t.Context(), []string{"admin", "no-such-command"}); code == 0 {
		t.Fatal("a wrong command: exit code 0")
	}
}

// TestTUIRunReadCancel: a read of the palette ends when the TUI cancels its context (esc), not at the deadline of the
// command. The agent socket accepts the connection and never answers.
func TestTUIRunReadCancel(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	out, code := tuiRunRead(ctx, []string{"admin", "-dir", t.TempDir(), "-socket", sock, "user", "list"})
	if code == 0 {
		t.Fatalf("a cancelled read: exit code 0: %q", out)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the read ended after %s, not at the cancel: %q", d, out)
	}
}
