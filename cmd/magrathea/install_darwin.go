//go:build darwin

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/hooks"
	"github.com/scm2342/magrathea/internal/hostdns"
	"github.com/scm2342/magrathea/internal/syscmd"
)

// darwinPaths puts the folder of the binary into the PATH of the shells (path_helper).
const darwinPaths = "/etc/paths.d/magrathea"

// darwinCommandLink puts the command into the PATH of all shells (also a shell of nix-darwin, which does not read
// /etc/paths.d).
const darwinCommandLink = "/usr/local/bin/magrathea"

// darwinRun runs a command of the system (internal/syscmd: not from PATH).
func darwinRun(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd, err := syscmd.Command(ctx, name, args...)
	if err != nil {
		return nil, err
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// darwinEnsureUser makes the group and the user _magrathea when they do not exist (plan 51 §2).
func darwinEnsureUser(stdout io.Writer) error {
	if _, err := darwinRun("dscl", ".", "-read", "/Users/"+darwinUser); err == nil {
		return nil
	}
	users, err := darwinRun("dscl", ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return err
	}
	groups, err := darwinRun("dscl", ".", "-list", "/Groups", "PrimaryGroupID")
	if err != nil {
		return err
	}
	id, err := freeSystemID(append(dsclIDs(users), dsclIDs(groups)...))
	if err != nil {
		return err
	}
	for _, args := range dsclCreate(id) {
		if _, err := darwinRun("dscl", args...); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "made the user and the group %s (ID %d)\n", darwinUser, id)
	return nil
}

// installMain installs the launchd daemon of a device on macOS (plan 51 §2): the binary in a folder of root, the
// user _magrathea, the plist of `magrathea service`, the rotation of its log. A server node and the edge have no
// installation on macOS.
func installMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	binDir := fs.String("bin-dir", darwinBinDir,
		"`dir`ectory of the copy of the binary that runs as root (it and each folder above it: of root, only root can write)")
	hooksFlag := fs.Bool("hooks", false, "run the local hooks of "+hooks.DefaultDir+" (magrathea hooks, as root); "+
		"-hooks=false turns them off; without the flag, the choice of the installation stays")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: sudo magrathea install [-bin-dir "+darwinBinDir+"] [-hooks[=false]] (a device; macOS)")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea install: %v\n", err)
			return 1
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary: sudo magrathea install"))
		}
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		if self, err = filepath.EvalSymlinks(self); err != nil {
			return fail(err)
		}
		// The folder of the binary belongs to root: else a program of the user could change the binary of root.
		dir, err := installBinDir(*binDir)
		if err != nil {
			return fail(err)
		}
		if err := rootOnlyFolders(dir, os.Lstat, ownedByRoot); err != nil {
			return fail(err)
		}
		target := filepath.Join(dir, "magrathea")
		if self != target {
			b, err := os.ReadFile(self)
			if err != nil {
				return fail(err)
			}
			if err := generation.WriteFileAtomic(target, b, 0o755); err != nil {
				return fail(err)
			}
		}
		if err := darwinEnsureUser(stdout); err != nil {
			return fail(err)
		}
		// Release 0.44: the device keys are plain files in the state folder (ADR-0081): not in Time Machine.
		if err := excludeFromBackup(darwinRun, defaultAgentDir); err != nil {
			fmt.Fprintf(stderr, "warning: the state folder stays in the backups of Time Machine: %v\n", err)
		}
		if err := generation.WriteFileAtomic(darwinPaths, []byte(dir+"\n"), 0o644); err != nil {
			return fail(err)
		}
		if err := linkCommand(darwinCommandLink, target); err != nil {
			fmt.Fprintf(stderr, "warning: %v\n", err)
		}
		// S-182: the service rotates its log; the newsyslog file of an older release goes.
		if err := os.Remove(darwinRotation); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
		hooksSet := false
		fs.Visit(func(f *flag.Flag) { hooksSet = hooksSet || f.Name == "hooks" })
		old, _ := os.ReadFile(launchdPlist)
		withHooks := installHooks(hooksSet, *hooksFlag, old)
		if err := generation.WriteFileAtomic(launchdPlist, launchdPlistFile(dir, withHooks), 0o644); err != nil {
			return fail(err)
		}
		// A new binary or plist: stop the old daemon first.
		if err := restartDaemon(darwinRun, time.Sleep); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "installed: %s runs %s service (the log: %s)\n", launchdLabel, target, darwinLog)
		// The tray of each user at the login, and at once for the user at the screen.
		if err := generation.WriteFileAtomic(trayAgentSystemPlist, trayAgentPlist(trayAgentLabel, target, nil), 0o644); err != nil {
			fmt.Fprintf(stderr, "warning: no tray at the login: %v\n", err)
		} else if err := startTrayAgent(darwinRun, consoleUID(), time.Sleep); err != nil {
			fmt.Fprintf(stderr, "warning: the tray starts at the next login: %v\n", err)
		} else {
			fmt.Fprintln(stdout, "the tray starts at the login of each user (the icon in the menu bar)")
		}
		if withHooks {
			fmt.Fprintf(stdout, "the local hooks are on: the files of %s (sudo magrathea install -hooks=false turns "+
				"them off)\n", hooks.DefaultDir)
		}
		fmt.Fprintln(stdout, "next: magrathea join <invitation> (as an administrator of the Mac), or magrathea gui")
		return 0
	}
}

// uninstallMain stops and removes the launchd daemon. With -purge, also the state, the user _magrathea and the files
// of the overlay DNS.
func uninstallMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	binDir := fs.String("bin-dir", darwinBinDir, "`dir`ectory of the copy of the binary")
	purge := fs.Bool("purge", false, "also remove the state directory and the user "+darwinUser)
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: sudo magrathea uninstall [-purge] [-bin-dir "+darwinBinDir+"]")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea uninstall: %v\n", err)
			return 1
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary: sudo magrathea uninstall"))
		}
		_, _ = darwinRun("launchctl", "bootout", "system/"+launchdLabel)
		if uid := consoleUID(); uid > 0 {
			_, _ = darwinRun("launchctl", "bootout", fmt.Sprintf("gui/%d/%s", uid, trayAgentLabel))
		}
		// S-308: install uses the folder without links.
		dir := *binDir
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			dir = r
		}
		if unlinkCommand(darwinCommandLink, filepath.Join(dir, "magrathea")) {
			fmt.Fprintln(stdout, "removed "+darwinCommandLink)
		}
		for _, f := range []string{launchdPlist, trayAgentSystemPlist, darwinRotation, darwinPaths,
			filepath.Join(dir, "magrathea")} {
			removeFile(stdout, f)
		}
		// Nebula removes its resolver files when it stops; this is for a stop without its cleanup (a crash).
		if err := hostdns.Clear(hostdns.ResolverDir); err != nil {
			fmt.Fprintf(stderr, "warning: %v\n", err)
		}
		if !*purge {
			fmt.Fprintf(stdout, "the state stays in %s (sudo magrathea uninstall -purge removes it)\n", defaultAgentDir)
			return 0
		}
		if err := os.RemoveAll(defaultAgentDir); err != nil {
			return fail(err)
		}
		if err := includeInBackup(darwinRun, defaultAgentDir); err != nil {
			fmt.Fprintf(stderr, "warning: %v\n", err)
		}
		fmt.Fprintln(stdout, "removed "+defaultAgentDir)
		// The log and its old files (S-182).
		removeFile(stdout, darwinLog)
		for i := range darwinLogKeep {
			removeFile(stdout, fmt.Sprintf("%s.%d", darwinLog, i))
		}
		for _, p := range []string{"/Users/" + darwinUser, "/Groups/" + darwinUser} {
			if _, err := darwinRun("dscl", ".", "-delete", p); err != nil {
				fmt.Fprintf(stderr, "warning: %v\n", err)
			}
		}
		return 0
	}
}

// consoleUID is the user at the screen: the owner of /dev/console (root at the login window); -1 when it is unknown.
func consoleUID() int {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return -1
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1
	}
	return int(st.Uid)
}

// ownedByRoot reports whether the file belongs to root.
func ownedByRoot(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// removeFile removes a file of the installation and says it.
func removeFile(stdout io.Writer, name string) {
	if err := os.Remove(name); err == nil {
		fmt.Fprintln(stdout, "removed "+name)
	}
}
