package main

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestLaunchdPlist (plan 51 §2): the daemon runs the copy of the binary in the folder of root with `service`, at the
// boot and again after a stop; the plist is valid XML also with a special character in the path.
func TestLaunchdPlist(t *testing.T) {
	b := launchdPlistFile("/Library/Magrathea/bin", false)
	for _, want := range []string{"<string>org.magrathea.service</string>",
		"<string>/Library/Magrathea/bin/magrathea</string>\n\t\t<string>service</string>",
		"<key>RunAtLoad</key>\n\t<true/>", "<key>KeepAlive</key>\n\t<true/>"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %q in\n%s", want, b)
		}
	}
	odd := launchdPlistFile("/opt/a&b<c", false)
	d := xml.NewDecoder(strings.NewReader(string(odd)))
	d.Strict, d.Entity = true, xml.HTMLEntity
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("not valid XML: %v\n%s", err, odd)
			}
			break
		}
	}
	if !strings.Contains(string(odd), "/opt/a&amp;b&lt;c/magrathea") {
		t.Errorf("not escaped:\n%s", odd)
	}
	// S-182: launchd does not open the log (the service writes and rotates it).
	if strings.Contains(string(b), "StandardOutPath") || strings.Contains(string(b), "StandardErrorPath") {
		t.Errorf("output paths in the plist:\n%s", b)
	}
}

// TestTrayAgentPlist (plan 51): the LaunchAgent of the tray starts `magrathea tray` with the flags at the login, only
// in the desktop session; each argument is escaped.
func TestTrayAgentPlist(t *testing.T) {
	b := string(trayAgentPlist(trayUserAgentLabel, "/Library/Magrathea/bin/magrathea", []string{"-gui-mode", "a&b"}))
	for _, want := range []string{"<string>org.magrathea.tray.user</string>",
		"<string>/Library/Magrathea/bin/magrathea</string>\n\t\t<string>tray</string>\n\t\t<string>-gui-mode</string>\n\t\t<string>a&amp;b</string>",
		"<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>"} {
		if !strings.Contains(b, want) {
			t.Errorf("no %q in\n%s", want, b)
		}
	}
}

// TestDarwinUser: the ID of _magrathea is free for users and groups, from 300 to 499; dscl makes a user without a
// password, a shell or a home.
func TestDarwinUser(t *testing.T) {
	used := dsclIDs([]byte("_www 70\n_spotlight 89\nalice 501\n_x 300\n_y 301\n\n"))
	if len(used) != 5 {
		t.Fatalf("ids %v", used)
	}
	if id, err := freeSystemID(used, darwinUser); err != nil || id != 302 {
		t.Errorf("free id %d %v", id, err)
	}
	all := make([]int, 0, 200)
	for i := 300; i < 500; i++ {
		all = append(all, i)
	}
	// S-376 (SR-2026-12-15b): the error names the user that install makes.
	if _, err := freeSystemID(all, "_magrathea_signer"); err == nil || !strings.Contains(err.Error(), "_magrathea_signer") {
		t.Errorf("no free id: %v", err)
	}
	cmds := dsclCreate(302)
	text := ""
	for _, c := range cmds {
		text += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{"/Users/_magrathea UniqueID 302", "/Groups/_magrathea PrimaryGroupID 302",
		"/Users/_magrathea Password *", "/Users/_magrathea UserShell /usr/bin/false", "/Users/_magrathea IsHidden 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

// fakeLaunchd is launchctl for restartDaemon: after bootout, the job stays loaded for `lingers` more queries (launchd
// stops the supervisor and its children first); bootstrap of a loaded job fails as on macOS ("Bootstrap failed: 5").
type fakeLaunchd struct {
	loaded  bool
	lingers int
	calls   []string
}

func (f *fakeLaunchd) run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(append([]string{name}, args...), " "))
	switch args[0] {
	case "bootout":
		if !f.loaded {
			return nil, errors.New("not loaded")
		}
		f.lingers--
		if f.lingers < 0 {
			f.loaded = false
		}
		return nil, nil
	case "print":
		if !f.loaded {
			return nil, errors.New("could not find service")
		}
		f.lingers--
		if f.lingers < 0 {
			f.loaded = false
		}
		return []byte("state = running"), nil
	case "bootstrap":
		if f.loaded {
			return nil, errors.New("Bootstrap failed: 5: Input/output error")
		}
		f.loaded = true
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected %v", args)
}

// TestRestartDaemon (plan 51, level C): a second `magrathea install` (an update) waits until launchd removed the old
// job, then loads the new one; the first installation loads it directly.
func TestRestartDaemon(t *testing.T) {
	for _, f := range []*fakeLaunchd{{loaded: true, lingers: 2}, {loaded: false}} {
		if err := restartDaemon(f.run, func(time.Duration) {}); err != nil {
			t.Fatalf("restartDaemon: %v (the calls: %q)", err, f.calls)
		}
		if !f.loaded {
			t.Errorf("the job is not loaded (the calls: %q)", f.calls)
		}
	}
	stuck := &fakeLaunchd{loaded: true, lingers: 1 << 30}
	if err := restartDaemon(stuck.run, func(time.Duration) {}); err == nil {
		t.Error("no error while the old job stays loaded")
	}
}

// TestStartTrayAgent (the field test of the Homebrew tap): `sudo magrathea install` starts the tray of the user at the
// screen at once, from the LaunchAgent of all users; a tray that runs from an older agent stops first. Without a
// user at the screen (the login window: root), nothing starts.
func TestStartTrayAgent(t *testing.T) {
	for _, f := range []*fakeLaunchd{{loaded: true, lingers: 2}, {loaded: false}} {
		if err := startTrayAgent(f.run, 501, func(time.Duration) {}); err != nil {
			t.Fatalf("startTrayAgent: %v (the calls: %q)", err, f.calls)
		}
		if !f.loaded {
			t.Errorf("the tray is not loaded (the calls: %q)", f.calls)
		}
		want := "launchctl bootstrap gui/501 /Library/LaunchAgents/org.magrathea.tray.plist"
		if last := f.calls[len(f.calls)-1]; last != want {
			t.Errorf("the last call %q, want %q", last, want)
		}
		if f.calls[0] != "launchctl bootout gui/501/org.magrathea.tray" {
			t.Errorf("the first call %q: not the bootout of the old tray", f.calls[0])
		}
	}
	none := &fakeLaunchd{}
	if err := startTrayAgent(none.run, 0, func(time.Duration) {}); err != nil || len(none.calls) != 0 {
		t.Errorf("the login window: %v, the calls %q", err, none.calls)
	}
}

// TestKeychainState (ADR-0081): a state whose keys a build with the keychain encrypted gets a clear error; a state
// without the file or with the protection none starts.
func TestKeychainState(t *testing.T) {
	dir := t.TempDir()
	if err := keychainState(dir); err != nil {
		t.Fatalf("no file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key-protection"), []byte("none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keychainState(dir); err != nil {
		t.Fatalf("none: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key-protection"), []byte("keychain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keychainState(dir); err == nil || !strings.Contains(err.Error(), "uninstall -purge") {
		t.Fatalf("keychain: %v", err)
	}
}

// TestCommandLink (plan 51): install links the command into a folder of the PATH when the name is free or is its own
// link; it does not replace a file of another program (Homebrew on an Intel Mac); uninstall removes only its own link.
func TestCommandLink(t *testing.T) {
	skipOnWindows(t, "the paths of macOS")
	dir := t.TempDir()
	target := filepath.Join(dir, "bin", "magrathea")
	link := filepath.Join(dir, "local", "bin", "magrathea")
	for range 2 { // the second install keeps it
		if err := linkCommand(link, target); err != nil {
			t.Fatal(err)
		}
		if got, err := os.Readlink(link); err != nil || got != target {
			t.Fatalf("the link: %q, %v", got, err)
		}
	}
	if !unlinkCommand(link, target) {
		t.Error("its own link stays")
	}
	if _, err := os.Lstat(link); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the link stays: %v", err)
	}
	// Another program has the name: install and uninstall keep it.
	if err := os.Symlink("/opt/other/magrathea", link); err != nil {
		t.Fatal(err)
	}
	if err := linkCommand(link, target); err == nil {
		t.Error("no message for the link of another program")
	}
	if unlinkCommand(link, target) {
		t.Error("uninstall removed the link of another program")
	}
	if got, _ := os.Readlink(link); got != "/opt/other/magrathea" {
		t.Errorf("the link of another program changed: %q", got)
	}
}

// fakeInfo is a FileInfo of the test of rootOnlyFolders: the owner is in the name of the system data.
type fakeInfo struct {
	mode os.FileMode
	uid  int
}

func (f fakeInfo) Name() string       { return "" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() os.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return f.uid }

// TestRootOnlyFolders (S-185): the folder of the binary and each folder above it belong to root, and only root can
// write them.
func TestRootOnlyFolders(t *testing.T) {
	skipOnWindows(t, "the paths of macOS")
	dir := os.ModeDir | 0o755
	tree := map[string]fakeInfo{"/": {dir, 0}, "/Library": {dir, 0}, "/Library/Magrathea": {dir, 0},
		"/Library/Magrathea/bin": {dir, 0}, "/Users": {dir, 0}, "/Users/eve": {dir, 501},
		"/Users/eve/root": {dir, 0}, "/opt": {os.ModeDir | 0o777, 0}, "/opt/bin": {dir, 0}}
	lstat := func(p string) (os.FileInfo, error) {
		if fi, ok := tree[p]; ok {
			return fi, nil
		}
		return nil, os.ErrNotExist
	}
	owned := func(fi os.FileInfo) bool { return fi.Sys().(int) == 0 }
	if err := rootOnlyFolders("/Library/Magrathea/bin", lstat, owned); err != nil {
		t.Errorf("the default folder: %v", err)
	}
	for _, d := range []string{"/Users/eve/root", "/opt/bin"} {
		if err := rootOnlyFolders(d, lstat, owned); err == nil {
			t.Errorf("%s: accepted", d)
		}
	}
}

// TestLaunchdHooks (release 0.44): `sudo magrathea install -hooks` gives the daemon `service -hooks` (the local hooks,
// off by default); `-hooks=false` turns them off; without the flag, install keeps the choice of the plist.
func TestLaunchdHooks(t *testing.T) {
	on, off := launchdPlistFile("/b", true), launchdPlistFile("/b", false)
	if !strings.Contains(string(on), "<string>service</string>\n\t\t<string>-hooks</string>") || !plistHooks(on) {
		t.Errorf("-hooks:\n%s", on)
	}
	if strings.Contains(string(off), "-hooks") || plistHooks(off) || plistHooks(nil) {
		t.Errorf("without -hooks:\n%s", off)
	}
	for _, c := range []struct {
		set, value bool
		existing   []byte
		want       bool
	}{
		{false, false, nil, false}, // the first installation: off
		{false, false, on, true},   // install again: the choice stays
		{false, false, off, false},
		{true, true, off, true},
		{true, false, on, false},
	} {
		if got := installHooks(c.set, c.value, c.existing); got != c.want {
			t.Errorf("set %v value %v existing %v: %v", c.set, c.value, plistHooks(c.existing), got)
		}
	}
}

// TestBackupExclusion (release 0.44, ADR-0081): install makes the state folder and excludes it from Time Machine
// (the device keys are plain files in it); uninstall -purge removes the exclusion.
func TestBackupExclusion(t *testing.T) {
	skipOnWindows(t, "the paths of macOS")
	dir := filepath.Join(t.TempDir(), "db", "magrathea")
	var calls []string
	run := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	if err := excludeFromBackup(run, dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || (testplatform.UnixModes() && fi.Mode().Perm() != 0o750) {
		t.Errorf("the state folder: %v %v", fi, err)
	}
	if err := includeInBackup(run, dir); err != nil {
		t.Fatal(err)
	}
	want := []string{"tmutil addexclusion -p " + dir, "tmutil removeexclusion -p " + dir}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("the calls: %q", calls)
	}
	failing := func(string, ...string) ([]byte, error) { return []byte("no"), errors.New("exit 1") }
	if err := excludeFromBackup(failing, dir); err == nil {
		t.Error("no error of tmutil")
	}
}

// TestInstallBinDir (S-308, SR-2026-12-13c): the folder of the binary is absolute, and the plists, the copy and the
// link get the resolved folder (the one that rootOnlyFolders checks), not the path with the links.
func TestInstallBinDir(t *testing.T) {
	d := t.TempDir()
	realDir := filepath.Join(d, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	got, err := installBinDir(link)
	want, _ := filepath.EvalSymlinks(realDir)
	if err != nil || got != want {
		t.Errorf("installBinDir(%s) = %q, %v; want %q", link, got, err, want)
	}
	if _, err := installBinDir("bin"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("a relative folder: %v", err)
	}
	created := filepath.Join(d, "new", "bin")
	if got, err := installBinDir(created); err != nil || !strings.HasSuffix(got, filepath.Join("new", "bin")) {
		t.Errorf("a new folder: %q %v", got, err)
	}
}

// TestOverrideSystemTray (S-309, SR-2026-12-13c): the entry of -install-autostart has its own label, so that
// `sudo magrathea install` does not replace it and `launchctl disable` of one does not stop the other. As a file in
// ~/.config/autostart on Linux, the entry of the user replaces the tray of all users in the session of the user:
// -install-autostart disables the LaunchAgent of all users for the user, -remove-autostart enables it again.
func TestOverrideSystemTray(t *testing.T) {
	if trayUserAgentLabel == trayAgentLabel {
		t.Fatal("the same label")
	}
	for _, c := range []struct {
		install, system bool
		want            string
	}{
		{true, true, "launchctl disable gui/501/org.magrathea.tray"},
		{false, true, "launchctl enable gui/501/org.magrathea.tray"},
		{true, false, ""},
	} {
		var calls []string
		run := func(name string, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(append([]string{name}, args...), " "))
			return nil, nil
		}
		exists := func(p string) bool { return c.system && p == trayAgentSystemPlist }
		if err := overrideSystemTray(run, 501, exists, c.install); err != nil || strings.Join(calls, ";") != c.want {
			t.Errorf("install %v, system %v: %v %v", c.install, c.system, calls, err)
		}
	}
}
