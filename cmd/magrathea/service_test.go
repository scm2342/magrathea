//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestServiceNebulaWanted (S-96, SR-2026-12-04): the supervisor of `magrathea service` runs Nebula only with a
// configuration, and stops it for "disconnected" (ADR-0066) and for the marker "forgotten" of "Forget network" (the
// agent has no pid file of Nebula and waits for the stop).
func TestServiceNebulaWanted(t *testing.T) {
	dir := t.TempDir()
	touch := func(name string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if serviceNebulaWanted(dir) {
		t.Fatal("Nebula without a configuration")
	}
	touch("current/nebula.yml")
	if !serviceNebulaWanted(dir) {
		t.Fatal("no Nebula with a configuration")
	}
	touch("disconnected")
	if serviceNebulaWanted(dir) {
		t.Fatal("Nebula while disconnected")
	}
	if err := os.Remove(filepath.Join(dir, "disconnected")); err != nil {
		t.Fatal(err)
	}
	touch("forgotten")
	if serviceNebulaWanted(dir) {
		t.Fatal("Nebula during \"Forget network\"")
	}
}

// TestServiceBackoff (S-104, SR-2026-12-04): the pause before a new start of the agent doubles up to 30 seconds, and
// starts again at 1 second after the agent ran for a minute (one crash a day does not wait 30 seconds).
func TestServiceBackoff(t *testing.T) {
	for _, c := range []struct{ prev, ran, want time.Duration }{
		{0, 0, time.Second},
		{time.Second, time.Second, 2 * time.Second},
		{16 * time.Second, time.Second, 30 * time.Second},
		{30 * time.Second, 5 * time.Second, 30 * time.Second},
		{30 * time.Second, 2 * time.Minute, time.Second},
	} {
		if got := serviceBackoff(c.prev, c.ran); got != c.want {
			t.Errorf("serviceBackoff(%v, %v) = %v, want %v", c.prev, c.ran, got, c.want)
		}
	}
}

// TestServiceRefusals (S-108, SR-2026-12-04): the controls of the root supervisor. It refuses a symbolic link as one
// of its directories (root would change the owner of the target), a user that is not root, and a host where the
// systemd units of Magrathea run.
func TestServiceRefusals(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "state")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid()) //nolint:gosec // the IDs of the test user
	if err := serviceDir(link, uid, gid, 0o750); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a symbolic link: %v", err)
	}
	if fi, err := os.Stat(target); err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o700) {
		t.Fatalf("the target changed: %v %v", fi.Mode(), err)
	}
	made := filepath.Join(base, "run", "agent")
	if err := serviceDir(made, uid, gid, 0o750); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(made); err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o750) {
		t.Fatalf("the new directory: %v %v", fi.Mode(), err)
	}

	if os.Geteuid() != 0 {
		var out, errb bytes.Buffer
		if code := run([]string{"service"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "root is necessary") {
			t.Fatalf("not root: exit %d, %s", code, errb.String())
		}
	}

	// A systemctl that reports the unit of Nebula as active.
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\n[ \"$3\" = magrathea-nebula.service ]\n"), 0o755); err != nil { //nolint:gosec // a test script
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if !systemdActive() {
		t.Fatal("the running unit of Nebula is not seen")
	}
}

// TestServiceNebulaArgs (S-258, SR-2026-12-10): magrathea service gives the firewall mode and -forward-other to
// Nebula, and the directory of the Nebula socket as its runtime directory (the status file for the agent).
func TestServiceNebulaArgs(t *testing.T) {
	args, env := serviceNebulaArgs("/var/lib/magrathea", "/run/magrathea/nebula.sock", "protect", true)
	got := strings.Join(args, " ")
	if !strings.Contains(got, "-firewall protect") || !strings.Contains(got, "-forward-other") ||
		!strings.Contains(got, "-config /var/lib/magrathea/current/nebula.yml") {
		t.Errorf("args %q", got)
	}
	if !slicesContains(env, "RUNTIME_DIRECTORY=/run/magrathea") {
		t.Errorf("env %q", env)
	}
	args, _ = serviceNebulaArgs("/var/lib/magrathea", "/run/magrathea/nebula.sock", "", false)
	if got := strings.Join(args, " "); strings.Contains(got, "-firewall") || strings.Contains(got, "-forward-other") {
		t.Errorf("the defaults: %q", got)
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// TestServiceHooksArgs (release 0.44): magrathea service -hooks runs `magrathea hooks` with the socket and the state
// directory of its agent (the routing.json of the events).
func TestServiceHooksArgs(t *testing.T) {
	got := strings.Join(serviceHooksArgs("/var/run/magrathea-agent/agent.sock", "/var/db/magrathea"), " ")
	if got != "hooks -socket /var/run/magrathea-agent/agent.sock -agent-dir /var/db/magrathea" {
		t.Errorf("args %q", got)
	}
}

// TestServiceHooksEnd (S-297, SR-2026-12-13b): the child `magrathea hooks` ends with the service (the parent-death
// signal, as the agent and Nebula), so that a new service does not run a second hook runner.
func TestServiceHooksEnd(t *testing.T) {
	h := &serviceHooks{self: "/bin/true", args: []string{"hooks"}}
	c := h.command()
	if c.SysProcAttr == nil || c.SysProcAttr.Pdeathsig != syscall.SIGTERM || c.SysProcAttr.Credential != nil {
		t.Errorf("the hooks child: %+v", c.SysProcAttr)
	}
}
