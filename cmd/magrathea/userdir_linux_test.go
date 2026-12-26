//go:build linux

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestUserDirNoSymlinks (F25 of the security review of 0.11.0): `sudo magrathea up` writes the pid files and the
// log in the directory of the user. A symbolic link of the user must not move a write (or a chown) of root out of
// that directory.
func TestUserDirNoSymlinks(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	d, err := openUserDir(home, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if err := d.mkdirAll(".local/state/magrathea/run", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.writePid(".local/state/magrathea/run/up.pid", 42); err != nil {
		t.Fatal(err)
	}
	if pid := d.readPid(".local/state/magrathea/run/up.pid"); pid != 42 {
		t.Fatalf("pid %d", pid)
	}

	// The final component is a link to a file outside: the pid file is a new file, the target stays.
	target := filepath.Join(outside, "passwd")
	if err := os.WriteFile(target, []byte("root:x:0:0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(home, ".local/state/magrathea/run/agent.pid")
	if err := os.Symlink(target, pidFile); err != nil {
		t.Fatal(err)
	}
	if err := d.writePid(".local/state/magrathea/run/agent.pid", 7); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "root:x:0:0\n" {
		t.Fatalf("the target changed: %q", b)
	}
	if fi, err := os.Lstat(pidFile); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the pid file is not a regular file: %v %v", fi, err)
	}

	// A directory component is a link to a directory outside: each operation fails.
	run := filepath.Join(home, ".local/state/magrathea/run")
	if err := os.RemoveAll(run); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, run); err != nil {
		t.Fatal(err)
	}
	if err := d.writePid(".local/state/magrathea/run/up.pid", 1); err == nil {
		t.Error("writePid through a linked directory")
	}
	if err := d.mkdirAll(".local/state/magrathea/run/x", 0o700); err == nil {
		t.Error("mkdirAll through a linked directory")
	}
	if err := os.WriteFile(filepath.Join(outside, "nebula.pid"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if pid := d.readPid(".local/state/magrathea/run/nebula.pid"); pid != 0 {
		t.Errorf("readPid through a linked directory: %d", pid)
	}
	if err := d.remove(".local/state/magrathea/run/nebula.pid"); err == nil {
		t.Error("remove through a linked directory")
	}
	if _, err := os.Stat(filepath.Join(outside, "nebula.pid")); err != nil {
		t.Errorf("the file outside is removed: %v", err)
	}
	if _, err := d.openLog(".local/state/magrathea/run/nebula.log"); err == nil {
		t.Error("openLog through a linked directory")
	}
}

// TestUserDirLog: the log is a regular file of the user with one link; else root makes a new one.
func TestUserDirLog(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	d, err := openUserDir(home, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	target := filepath.Join(outside, "shadow")
	if err := os.WriteFile(target, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A hard link (possible without fs.protected_hardlinks) and a symbolic link: both are replaced.
	for _, link := range []func(string, string) error{os.Link, os.Symlink} {
		_ = os.Remove(filepath.Join(home, "nebula.log"))
		if err := link(target, filepath.Join(home, "nebula.log")); err != nil {
			t.Fatal(err)
		}
		f, err := d.openLog("nebula.log")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("log line\n")
		_ = f.Close()
		if b, _ := os.ReadFile(target); string(b) != "secret\n" {
			t.Fatalf("the target changed: %q", b)
		}
	}
	f, err := d.openLog("nebula.log") // an existing log of the user: append
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("second\n")
	_ = f.Close()
	if b, _ := os.ReadFile(filepath.Join(home, "nebula.log")); string(b) != "log line\nsecond\n" {
		t.Fatalf("log %q", b)
	}
}

// TestSignalChecks: root signals a pid from a file of the user only when the process is of the user, or when it is
// `magrathea up` (this binary with the argument up).
func TestSignalChecks(t *testing.T) {
	c := exec.Command("sleep", "30")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	pid := c.Process.Pid
	if err := signalUserProcess(pid, os.Getuid()+1, syscall.Signal(0)); err == nil {
		t.Error("a process of another user")
	}
	if err := signalUpProcess(pid, syscall.Signal(0)); err == nil { // the VM test up-mode has the positive case
		t.Errorf("sleep as magrathea up: %v", err)
	}
	if err := signalUserProcess(os.Getpid(), os.Getuid(), syscall.Signal(0)); err != nil {
		t.Errorf("own process: %v", err)
	}
	if err := signalUserProcess(pid, os.Getuid(), syscall.SIGTERM); err != nil {
		t.Errorf("a process of the user: %v", err)
	}
	if err := c.Wait(); err == nil {
		t.Error("sleep did not stop")
	}
}

// TestReadJoinFile: root gives the user only a join text, never other content of a file (F25).
func TestReadJoinFile(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(secret, []byte("root:$6$secret:19000::::::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "owner.mgjoin")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	text, err := readJoinFile(link)
	if err == nil || text != "" || strings.Contains(err.Error(), "secret") {
		t.Fatalf("text %q, err %v", text, err)
	}
}

// TestReadBeneath: dns.json through the link current of the generations; a link out of the state directory fails.
func TestReadBeneath(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	d, err := openUserDir(home, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	state := filepath.Join(home, "state")
	if err := os.MkdirAll(filepath.Join(state, "generations", "3"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "generations", "3", "dns.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("generations/3", filepath.Join(state, "current")); err != nil {
		t.Fatal(err)
	}
	if b, err := d.readBeneath("state", "current/dns.json", 1<<20); err != nil || string(b) != "{}" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := d.readBeneath("state", "current/dns.json", 1); err == nil {
		t.Error("no size limit")
	}
	if err := os.WriteFile(filepath.Join(outside, "dns.json"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{outside, "../../" + filepath.Base(outside)} {
		_ = os.Remove(filepath.Join(state, "current"))
		if err := os.Symlink(target, filepath.Join(state, "current")); err != nil {
			t.Fatal(err)
		}
		if b, err := d.readBeneath("state", "current/dns.json", 1<<20); err == nil {
			t.Errorf("link %s: %q", target, b)
		}
	}
}

// TestUserDirRemoveAll: down -purge removes the state of up below the home directory; a link of the user does not
// move the removal (also by root) out of it (F25).
func TestUserDirRemoveAll(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	d, err := openUserDir(home, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(home, ".local/state/magrathea")
	if err := os.MkdirAll(filepath.Join(state, "generations", "3"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"agent.json", "generations/3/nebula.yml"} {
		if err := os.WriteFile(filepath.Join(state, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Links inside: to a directory and a file outside. Only the links go.
	if err := os.Symlink(outside, filepath.Join(state, "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keep, filepath.Join(state, "generations", "link")); err != nil {
		t.Fatal(err)
	}
	if err := d.removeAll(".local/state/magrathea"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(state); !os.IsNotExist(err) {
		t.Fatalf("the state is still there: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("a file outside is removed: %v", err)
	}
	if err := d.removeAll(".local/state/magrathea"); err != nil {
		t.Errorf("a second removal: %v", err)
	}
	// A directory component is a link to outside: the removal fails, outside stays.
	if err := os.RemoveAll(filepath.Join(home, ".local/state")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "magrathea"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".local/state")); err != nil {
		t.Fatal(err)
	}
	if err := d.removeAll(".local/state/magrathea"); err == nil {
		t.Error("a removal through a linked directory")
	}
	if _, err := os.Stat(filepath.Join(outside, "magrathea")); err != nil {
		t.Errorf("the directory outside is removed: %v", err)
	}
}

// TestDownPurge: down -purge deletes the state of up after a confirmation (here no up runs), also the log and its
// old files (S-573).
func TestDownPurge(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	state := filepath.Join(home, upStateDir)
	if err := os.MkdirAll(filepath.Join(state, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"nebula.log", "nebula.log.1", "nebula.log.1.gz", "nebula.log.1.gz.tmp"} {
		if err := os.WriteFile(filepath.Join(state, f), []byte("log\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	saved := stdin
	defer func() { stdin = saved }()
	for _, c := range []struct {
		args  []string
		input string
		gone  bool
	}{
		{[]string{"down", "-purge"}, "n\n", false},
		{[]string{"down", "-purge"}, "", false},
		{[]string{"down", "-purge"}, "y\n", true},
	} {
		stdin = strings.NewReader(c.input)
		var out, errb bytes.Buffer
		code := run(c.args, &out, &errb)
		_, err := os.Stat(state)
		if gone := os.IsNotExist(err); gone != c.gone {
			t.Fatalf("%q with %q: code %d, gone %v; %s %s", c.args, c.input, code, gone, out.String(), errb.String())
		}
		if c.gone && (code != 0 || !strings.Contains(out.String(), "magrathea admin device revoke")) {
			t.Errorf("code %d, %q", code, out.String())
		}
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"down", "-purge", "-yes"}, &out, &errb); code != 0 {
		t.Fatalf("-yes: code %d, %s", code, errb.String())
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Error("-yes: the state stays")
	}
}
