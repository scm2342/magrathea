//go:build openbsd || freebsd

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/hooks"
	"github.com/scm2342/magrathea/internal/syscmd"
)

// bsdRun runs a command of the system (internal/syscmd: not from PATH).
func bsdRun(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd, err := syscmd.Command(ctx, args[0], args[1:]...)
	if err != nil {
		return err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// bsdEnsureUser makes the group and the user _magrathea when they do not exist, with a free ID from 300 to 499.
func bsdEnsureUser(x cmdIO) error {
	if _, err := user.Lookup(bsdUser); err == nil {
		return nil
	}
	passwd, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return err
	}
	group, err := os.ReadFile("/etc/group")
	if err != nil {
		return err
	}
	id, err := freeSystemID(etcIDs(passwd, group))
	if err != nil {
		return err
	}
	for _, c := range bsdUserAdd(runtime.GOOS, id) {
		if err := bsdRun(c...); err != nil {
			return err
		}
	}
	fmt.Fprintf(x.stdout, "made the user and the group %s (ID %d)\n", bsdUser, id)
	return nil
}

// installMain installs the rc.d service of a device on OpenBSD and FreeBSD (plan 57 §4.1): the binary in a folder of
// root, the user _magrathea, the rc.d script of `magrathea service`, enabled and started. An update is `magrathea
// install` again.
func installMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	binDir := fs.String("bin-dir", bsdBinDir,
		"`dir`ectory of the binary that runs as root (it and each folder above it: of root, only root can write)")
	hooksFlag := fs.Bool("hooks", false, "run the local hooks of "+hooks.DefaultDir+" (magrathea hooks, as root); "+
		"-hooks=false turns them off; without the flag, the choice of the installation stays")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea install [-bin-dir "+bsdBinDir+"] [-hooks[=false]] (root; a device)")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea install: %v\n", err)
			return 1
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary (doas or su)"))
		}
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		if self, err = filepath.EvalSymlinks(self); err != nil {
			return fail(err)
		}
		// The folder of the binary belongs to root: else another user could change the binary of root.
		dir, err := installBinDir(*binDir)
		if err != nil {
			return fail(err)
		}
		if err := rootOnlyFolders(dir, os.Lstat, ownedByRoot); err != nil {
			return fail(err)
		}
		hooksSet := false
		fs.Visit(func(f *flag.Flag) { hooksSet = hooksSet || f.Name == "hooks" })
		old, _ := os.ReadFile(rcScriptPath(runtime.GOOS))
		withHooks := *hooksFlag
		if !hooksSet {
			withHooks = rcHooks(old)
		}
		script, err := rcScript(runtime.GOOS, dir, withHooks)
		if err != nil {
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
		if err := bsdEnsureUser(x); err != nil {
			return fail(err)
		}
		if err := os.MkdirAll(filepath.Dir(rcScriptPath(runtime.GOOS)), 0o755); err != nil {
			return fail(err)
		}
		if err := generation.WriteFileAtomic(rcScriptPath(runtime.GOOS), script, 0o555); err != nil {
			return fail(err)
		}
		for _, c := range rcStart(runtime.GOOS) {
			if err := bsdRun(c...); err != nil {
				return fail(err)
			}
		}
		fmt.Fprintf(stdout, "installed: the rc.d service %s runs %s service (the log: %s)\n", rcName, target, serviceLog)
		if withHooks {
			fmt.Fprintf(stdout, "the local hooks are on: the files of %s (magrathea install -hooks=false turns them "+
				"off)\n", hooks.DefaultDir)
		}
		fmt.Fprintln(stdout, "next: magrathea join <invitation> (as root or a member of the group wheel)")
		return 0
	}
}

// uninstallMain stops and removes the rc.d service. With -purge, also the state, the log and the user _magrathea.
func uninstallMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	binDir := fs.String("bin-dir", bsdBinDir, "`dir`ectory of the binary")
	purge := fs.Bool("purge", false, "also remove the state directory, the log and the user "+bsdUser)
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea uninstall [-purge] [-bin-dir "+bsdBinDir+"] (root)")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea uninstall: %v\n", err)
			return 1
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary (doas or su)"))
		}
		if _, err := os.Stat(rcScriptPath(runtime.GOOS)); err == nil {
			for _, c := range rcStop(runtime.GOOS) {
				if err := bsdRun(c...); err != nil {
					fmt.Fprintf(stderr, "warning: %v\n", err)
				}
			}
		}
		dir := *binDir
		if r, err := filepath.EvalSymlinks(dir); err == nil {
			dir = r
		}
		removeFile(stdout, rcScriptPath(runtime.GOOS))
		removeFile(stdout, filepath.Join(dir, "magrathea"))
		if !*purge {
			fmt.Fprintf(stdout, "the state stays in %s (magrathea uninstall -purge removes it)\n", defaultAgentDir)
			return 0
		}
		if err := os.RemoveAll(defaultAgentDir); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "removed "+defaultAgentDir)
		removeFile(stdout, serviceLog)
		for i := range serviceLogKeep {
			removeFile(stdout, fmt.Sprintf("%s.%d", serviceLog, i))
		}
		// The user, then the group when it stays (pw userdel of FreeBSD removes it too).
		del := bsdUserDel(runtime.GOOS)
		for i, exists := range []func() bool{
			func() bool { _, err := user.Lookup(bsdUser); return err == nil },
			func() bool { _, err := user.LookupGroup(bsdUser); return err == nil },
		} {
			if !exists() {
				continue
			}
			if err := bsdRun(del[i]...); err != nil {
				fmt.Fprintf(stderr, "warning: %v\n", err)
			}
		}
		return 0
	}
}
