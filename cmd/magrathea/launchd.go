package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The installation of macOS (plan 51 §2): one launchd daemon runs `magrathea service`, the root supervisor. The
// binary of the daemon is a copy in a folder of root: the folder of Homebrew belongs to the user, and a program of the
// user must not change the binary that runs as root.
const (
	launchdLabel   = "org.magrathea.service"
	launchdPlist   = "/Library/LaunchDaemons/" + launchdLabel + ".plist"
	darwinBinDir   = "/Library/Magrathea/bin"
	darwinLog      = "/var/log/magrathea.log"
	darwinRotation = "/etc/newsyslog.d/magrathea.conf" // of an older release: install and uninstall remove it
	darwinUser     = "_magrathea"
)

// launchdPlistFile is the plist of the daemon: the binary in binDir, `service`, started at the boot and again after a
// stop. No output paths (S-182): the service writes darwinLog itself and rotates it (launchd would hold the file open,
// and newsyslog can not make it open the new file). hooks: `service -hooks`, the local hooks (release 0.44).
func launchdPlistFile(binDir string, hooks bool) []byte {
	esc := func(s string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + esc(binDir+"/magrathea") + `</string>
		<string>service</string>` + map[bool]string{true: "\n\t\t<string>-hooks</string>"}[hooks] + `
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>
`)
}

// plistHooks reports whether the plist of the daemon runs the local hooks (`service -hooks`).
func plistHooks(plist []byte) bool {
	return bytes.Contains(plist, []byte("<string>service</string>\n\t\t<string>-hooks</string>"))
}

// installHooks is the choice of the local hooks of `magrathea install`: the flag -hooks when it is set, else the
// choice of the installed plist (off at the first installation).
func installHooks(set, value bool, existing []byte) bool {
	if set {
		return value
	}
	return plistHooks(existing)
}

// excludeFromBackup makes the state folder dir (mode 0750; the service sets its owner) and excludes it from Time
// Machine (release 0.44): the device keys of macOS are plain files (ADR-0081), and a backup must not copy them. A
// fixed path (-p): the exclusion stays when the folder goes and comes again.
func excludeFromBackup(run func(name string, args ...string) ([]byte, error), dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if out, err := run("tmutil", "addexclusion", "-p", dir); err != nil {
		return fmt.Errorf("tmutil addexclusion -p %s: %v %s", dir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// includeInBackup removes the exclusion of excludeFromBackup (uninstall -purge).
func includeInBackup(run func(name string, args ...string) ([]byte, error), dir string) error {
	if out, err := run("tmutil", "removeexclusion", "-p", dir); err != nil {
		return fmt.Errorf("tmutil removeexclusion -p %s: %v %s", dir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// freeSystemID is the first ID from 300 to 499 that no user and no group of the Mac has (the system users of macOS
// have IDs below 500, and the IDs of Apple are below 300); name is the user for the error (S-376).
func freeSystemID(used []int, name string) (int, error) {
	for id := 300; id < 500; id++ {
		if !slices.Contains(used, id) {
			return id, nil
		}
	}
	return 0, fmt.Errorf("no free ID from 300 to 499 for the user %s", name)
}

// dsclIDs reads the IDs of `dscl . -list /Users UniqueID` or `dscl . -list /Groups PrimaryGroupID`.
func dsclIDs(out []byte) []int {
	var ids []int
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			if id, err := strconv.Atoi(f[1]); err == nil {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// dsclCreate are the dscl commands that make the group and the user _magrathea with the ID id (no password, no
// shell, no home, hidden).
func dsclCreate(id int) [][]string {
	g, u, n := "/Groups/"+darwinUser, "/Users/"+darwinUser, strconv.Itoa(id)
	return [][]string{
		{".", "-create", g},
		{".", "-create", g, "PrimaryGroupID", n},
		{".", "-create", g, "RealName", "Magrathea"},
		{".", "-create", g, "Password", "*"},
		{".", "-create", u},
		{".", "-create", u, "UniqueID", n},
		{".", "-create", u, "PrimaryGroupID", n},
		{".", "-create", u, "RealName", "Magrathea"},
		{".", "-create", u, "UserShell", "/usr/bin/false"},
		{".", "-create", u, "NFSHomeDirectory", "/var/empty"},
		{".", "-create", u, "Password", "*"},
		{".", "-create", u, "IsHidden", "1"},
	}
}

// joinThroughAgent are the socket and -agent-only of a join on macOS (plan 51): an invitation, and from release 0.44
// also a join through an IdP or an access request (-idp, -device, -web, -request), goes through the running agent of
// `magrathea service` (it makes the keys as _magrathea); a direct join would write the state as the caller. A join
// into a folder of -dir keeps its own way.
func joinThroughAgent(socket, flagSocket string, flagOnly, dirSet bool) (string, bool) {
	if dirSet {
		return flagSocket, flagOnly
	}
	if flagSocket == "" {
		flagSocket = socket
	}
	return flagSocket, true
}

// trayAgentLabel is the LaunchAgent of the tray for all users (`sudo magrathea install`, plan 51).
const trayAgentLabel = "org.magrathea.tray"

// trayUserAgentLabel is the LaunchAgent of `magrathea tray -install-autostart` (S-309: not the label of all users).
const trayUserAgentLabel = trayAgentLabel + ".user"

// trayAgentPlist is a LaunchAgent of the tray on macOS: the tray with the flags args at the login of the user, in the
// desktop session (Aqua) only; not again after Quit.
func trayAgentPlist(label, program string, args []string) []byte {
	esc := func(s string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	var argv strings.Builder
	for _, a := range append([]string{program, "tray"}, args...) {
		argv.WriteString("\t\t<string>" + esc(a) + "</string>\n")
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + label + `</string>
	<key>ProgramArguments</key>
	<array>
` + argv.String() + `	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
</dict>
</plist>
`)
}

// restartDaemon stops the old job of the daemon and loads the plist again (a first installation, or an update). launchd
// removes a job some time after bootout (the supervisor stops the agent and Nebula first), and a bootstrap of a job that
// is still loaded fails ("Bootstrap failed: 5"): wait until `launchctl print` does not find it, up to one minute.
func restartDaemon(run func(name string, args ...string) ([]byte, error), sleep func(time.Duration)) error {
	return restartJob(run, "system", launchdLabel, launchdPlist, sleep)
}

// restartJob stops the job label of the launchd domain, waits until launchd removed it, and loads plist.
func restartJob(run func(name string, args ...string) ([]byte, error), domain, label, plist string,
	sleep func(time.Duration)) error {
	_, _ = run("launchctl", "bootout", domain+"/"+label) // an error: it did not run
	for i := 0; ; i++ {
		if _, err := run("launchctl", "print", domain+"/"+label); err != nil {
			break // not loaded
		}
		if i == 120 {
			return fmt.Errorf("launchd did not remove the old job %s in one minute", label)
		}
		sleep(500 * time.Millisecond)
	}
	_, err := run("launchctl", "bootstrap", domain, plist)
	return err
}

// trayAgentSystemPlist is the LaunchAgent of the tray for all users: `sudo magrathea install` writes it (as the
// autostart file of the Linux packages); each user starts the tray at the login.
const trayAgentSystemPlist = "/Library/LaunchAgents/" + trayAgentLabel + ".plist"

// startTrayAgent starts the tray at once in the desktop session of the user uid at the screen (the console), from
// trayAgentSystemPlist: without it, the tray comes only at the next login. A tray of an older agent with the same label
// stops first. uid 0 (the login window) or less: no user at the screen, nothing starts.
func startTrayAgent(run func(name string, args ...string) ([]byte, error), uid int, sleep func(time.Duration)) error {
	if uid <= 0 {
		return nil
	}
	return restartJob(run, "gui/"+strconv.Itoa(uid), trayAgentLabel, trayAgentSystemPlist, sleep)
}

// keychainState refuses a state whose device keys a build with the system keychain encrypted (ADR-0081: no keychain
// until a signed binary). The keys can not be opened without the items of that build.
func keychainState(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "key-protection"))
	if err != nil || strings.TrimSpace(string(b)) != "keychain" {
		return nil
	}
	return fmt.Errorf("the device keys in %s are encrypted with keys of the system keychain (a test build of 0.39): "+
		"run sudo magrathea uninstall -purge with that build, then install and join again", dir)
}

// linkCommand makes link a symbolic link to target. It keeps a file of another program with the same name (Homebrew
// on an Intel Mac links its magrathea there) and says so.
func linkCommand(link, target string) error {
	if got, err := os.Readlink(link); err == nil && got == target {
		return nil
	}
	if _, err := os.Lstat(link); err == nil {
		return fmt.Errorf("%s is a file of another program; the PATH has the magrathea of that program", link)
	}
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	return os.Symlink(target, link)
}

// unlinkCommand removes link when it is the link to target; it reports whether it removed it.
func unlinkCommand(link, target string) bool {
	if got, err := os.Readlink(link); err != nil || got != target {
		return false
	}
	return os.Remove(link) == nil
}

// overrideSystemTray: as a file in ~/.config/autostart on Linux, the entry of -install-autostart replaces the tray of
// all users in the session of the user (S-309). -install-autostart disables the LaunchAgent of all users for the user
// (install true), -remove-autostart enables it again. Nothing without the LaunchAgent of all users.
func overrideSystemTray(run func(name string, args ...string) ([]byte, error), uid int, exists func(string) bool,
	install bool) error {
	if !exists(trayAgentSystemPlist) {
		return nil
	}
	verb := "enable"
	if install {
		verb = "disable"
	}
	_, err := run("launchctl", verb, fmt.Sprintf("gui/%d/%s", uid, trayAgentLabel))
	return err
}

// installBinDir makes the folder of the copy of the binary and gives its resolved path (S-308): the check of
// rootOnlyFolders, the copy, the plists, the link and /etc/paths.d all use the same folder without links. The folder
// must be absolute: a relative one depends on the folder of sudo.
func installBinDir(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("-bin-dir %s: an absolute folder is necessary", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(dir)
}

// rootOnlyFolders checks dir and each folder above it up to / (S-185): a folder, of root, and only root can write it.
// Else a user who can write a folder above could rename the folder of the binary and put another binary that launchd
// runs as root. dir has no links (filepath.EvalSymlinks).
func rootOnlyFolders(dir string, lstat func(string) (os.FileInfo, error), owned func(os.FileInfo) bool) error {
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		fi, err := lstat(p)
		if err != nil {
			return err
		}
		if !fi.IsDir() || !owned(fi) || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be a folder of root that only root can write (also each folder above it: %s)",
				dir, p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}
