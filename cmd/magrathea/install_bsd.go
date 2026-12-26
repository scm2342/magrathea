//go:build openbsd || freebsd

package main

import (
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
	ctx, cancel := deadline(2 * time.Minute)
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
func bsdEnsureUser(x cmdIO) error { return bsdEnsureUserOf(x, bsdUser) }

// bsdEnsureUserOf makes the group and the user name when they do not exist, with a free ID from 300 to 499.
func bsdEnsureUserOf(x cmdIO, name string) error {
	if _, err := user.Lookup(name); err == nil {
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
	id, err := freeSystemID(etcIDs(passwd, group), name)
	if err != nil {
		return err
	}
	for _, c := range bsdUserAddOf(runtime.GOOS, name, id) {
		if err := bsdRun(c...); err != nil {
			return err
		}
	}
	fmt.Fprintf(x.stdout, "made the user and the group %s (ID %d)\n", name, id)
	return nil
}

// bsdEnsureServerUsers makes the users of the signer and of the server, and puts the server user into the group of
// the signer (its socket).
func bsdEnsureServerUsers(x cmdIO) error {
	for _, name := range []string{bsdSignerUser, bsdServerUser} {
		if err := bsdEnsureUserOf(x, name); err != nil {
			return err
		}
	}
	u, err := user.Lookup(bsdServerUser)
	if err != nil {
		return err
	}
	g, err := user.LookupGroup(bsdSignerUser)
	if err != nil {
		return err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id == g.Gid {
			return nil
		}
	}
	return bsdRun(bsdGroupMember(runtime.GOOS, bsdSignerUser, bsdServerUser)...)
}

// installServer installs the rc.d service magrathea_server of a server node (plan 57 §4.2): the binary, the users,
// the scripts magrathea-server-init and magrathea-server-join, and the service, enabled and started.
func installServer(x cmdIO, dir, self string) error {
	if _, err := os.Stat(rcScriptPath(runtime.GOOS)); err == nil {
		return errors.New("the service of a device is installed: a host is a device or a server node (as on Linux; " +
			"the node is the participant): magrathea uninstall first")
	}
	script, err := rcScriptOf(runtime.GOOS, dir, rcServerName, "service -server")
	if err != nil {
		return err
	}
	if err := installBinary(self, dir); err != nil {
		return err
	}
	if err := bsdEnsureServerUsers(x); err != nil {
		return err
	}
	for name, b := range map[string][]byte{"magrathea-server-init": serverInitScript(runtime.GOOS, dir),
		"magrathea-server-join": serverJoinScript(runtime.GOOS, dir)} {
		if err := generation.WriteFileAtomic(filepath.Join(dir, name), b, 0o555); err != nil {
			return err
		}
	}
	path := rcScriptPathOf(runtime.GOOS, rcServerName)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := generation.WriteFileAtomic(path, script, 0o555); err != nil {
		return err
	}
	for _, c := range rcStartOf(runtime.GOOS, rcServerName) {
		if err := bsdRun(c...); err != nil {
			return err
		}
	}
	fmt.Fprintf(x.stdout, "installed: the rc.d service %s runs %s service -server (the log: %s)\n", rcServerName,
		filepath.Join(dir, "magrathea"), bsdServerLog)
	fmt.Fprintln(x.stdout, "next: magrathea-server-init (a new network) or magrathea-server-join prepare (another node); "+
		"the service starts the server when the node has its node.json")
	return nil
}

// installBinary copies the running binary to dir/magrathea (not when it runs from there).
func installBinary(self, dir string) error {
	target := filepath.Join(dir, "magrathea")
	if self == target {
		return nil
	}
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(target, b, 0o755)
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
	server := fs.Bool("server", false, "install the service of a server node ("+rcServerName+"; default: the service "+
		"of a device)")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea install [-server] [-bin-dir "+bsdBinDir+"] [-hooks[=false]] (root)")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea install: %v\n", err)
			return exitCode(err)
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
		if *server {
			if hooksSet {
				return fail(errors.New("-hooks is for a device"))
			}
			if err := installServer(x, dir, self); err != nil {
				return fail(err)
			}
			return 0
		}
		if _, err := os.Stat(rcScriptPathOf(runtime.GOOS, rcServerName)); err == nil {
			return fail(errors.New("the service of a server node is installed: a host is a device or a server node " +
				"(the node is the participant): magrathea uninstall -server first"))
		}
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
		if err := installBinary(self, dir); err != nil {
			return fail(err)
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
	purge := fs.Bool("purge", false, "also remove the state directory, the log and the user "+bsdUser+" (-server: "+
		"the folders of the signer, the server and the backups with the keys of the node, the log and the users)")
	server := fs.Bool("server", false, "remove the service of a server node ("+rcServerName+")")
	yes := fs.Bool("yes", false, "with -purge -server: do not ask for the name of the network (automation)")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea uninstall [-server] [-purge] [-yes] [-bin-dir "+bsdBinDir+"] (root)")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea uninstall: %v\n", err)
			return exitCode(err)
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary (doas or su)"))
		}
		// S-374: only the role of this host, and the question of Linux before the removal of a network.
		_, derr := os.Stat(rcScriptPath(runtime.GOOS))
		_, nerr := os.Stat(rcScriptPathOf(runtime.GOOS, rcServerName))
		if err := uninstallRole(*server, derr == nil, nerr == nil); err != nil {
			return fail(err)
		}
		if *server && *purge && !*yes {
			if err := confirmNetworkRemoval(bsdServerPaths.serverDir, x.stdin, stderr); err != nil {
				return fail(err)
			}
		}
		if *server {
			if err := uninstallServer(x, *binDir, *purge); err != nil {
				return fail(err)
			}
			return 0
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
		for _, d := range devicePurgeFolders() {
			if err := os.RemoveAll(d); err != nil {
				return fail(err)
			}
			fmt.Fprintln(stdout, "removed "+d)
		}
		removeFile(stdout, serviceLog)
		for i := range serviceLogKeep {
			removeFile(stdout, fmt.Sprintf("%s.%d", serviceLog, i))
		}
		bsdRemoveUser(x, bsdUser)
		return 0
	}
}

// devicePurgeFolders are the folders that uninstall -purge removes: the state and the folders of the sockets (else
// they keep the ID of the removed user).
func devicePurgeFolders() []string {
	return []string{defaultAgentDir, filepath.Dir(defaultNebulaSocket), filepath.Dir(defaultSocket)}
}

// bsdRemoveUser removes the user name, then its group when it stays (pw userdel of FreeBSD removes it too).
func bsdRemoveUser(x cmdIO, name string) {
	del := bsdUserDelOf(runtime.GOOS, name)
	for i, exists := range []func() bool{
		func() bool { _, err := user.Lookup(name); return err == nil },
		func() bool { _, err := user.LookupGroup(name); return err == nil },
	} {
		if !exists() {
			continue
		}
		if err := bsdRun(del[i]...); err != nil {
			fmt.Fprintf(x.stderr, "warning: %v\n", err)
		}
	}
}

// uninstallServer stops and removes the service magrathea_server and the scripts. With purge, also the folders of
// the node (its keys), the log and the users.
func uninstallServer(x cmdIO, binDir string, purge bool) error {
	path := rcScriptPathOf(runtime.GOOS, rcServerName)
	if _, err := os.Stat(path); err == nil {
		for _, c := range rcStopOf(runtime.GOOS, rcServerName) {
			if err := bsdRun(c...); err != nil {
				fmt.Fprintf(x.stderr, "warning: %v\n", err)
			}
		}
	}
	dir := binDir
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	removeFile(x.stdout, path)
	for _, name := range []string{"magrathea-server-init", "magrathea-server-join", "magrathea"} {
		removeFile(x.stdout, filepath.Join(dir, name))
	}
	p := bsdServerPaths
	if !purge {
		fmt.Fprintf(x.stdout, "the state stays in %s, %s, %s and %s (magrathea uninstall -server -purge removes it)\n",
			p.signerDir, p.serverDir, p.serverKeysDir, p.backupDir)
		return nil
	}
	for _, d := range []string{p.signerDir, p.serverDir, p.backupDir, p.signerRun, p.serverRun, p.serverKeysDir} {
		if err := os.RemoveAll(d); err != nil {
			return err
		}
		fmt.Fprintln(x.stdout, "removed "+d)
	}
	removeFile(x.stdout, bsdServerLog)
	for i := range serviceLogKeep {
		removeFile(x.stdout, fmt.Sprintf("%s.%d", bsdServerLog, i))
	}
	for _, name := range []string{bsdServerUser, bsdSignerUser} {
		bsdRemoveUser(x, name)
	}
	return nil
}
