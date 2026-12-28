//go:build !darwin && !openbsd && !freebsd && !windows

package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/scm2342/magrathea/contrib"
	"github.com/scm2342/magrathea/internal/gateway"
)

// installMain installs Magrathea with systemd (question 77): the binary, the commands magrathea-join and
// magrathea-server-init, the users and the units of a device or of a server node. It enables the path units; the
// services start when the first configuration exists.
func installMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	server := fs.Bool("server", false, "install the units of a server node (default: the units of a device)")
	edgeRole := fs.Bool("edge", false, "install the unit of the edge, magrathea-edge (the configuration: /etc/magrathea/edge.yaml)")
	binDir := fs.String("bin-dir", "/usr/local/bin", "`dir`ectory of the binary and the commands (the units use it)")
	runtime := fs.Bool("runtime", false, "units and users only until the next restart (/run; for tests and a read-only /etc)")
	joinFile := fs.String("join-file", "", "a device: join with this join `file` once, by the unit magrathea-agent-join (a declarative join)")
	joinName := fs.String("join-name", "", "the name of the device for -join-file (default: the host name)")
	fingerprint := fs.String("fingerprint", "", "the fingerprint of the network (hex), necessary with -join-file")
	withoutPolkit := fs.Bool("without-polkit", false, "a device: install also without the polkit daemon "+
		"(then disconnect, connect and the overlay DNS do not work)")
	return func() int {
		if fs.NArg() != 0 || (*joinFile != "" && (*server || *edgeRole || *fingerprint == "")) || (*server && *edgeRole) {
			fmt.Fprintln(stderr, "usage: magrathea install [-server | -edge] [-without-polkit] [-bin-dir /usr/local/bin] [-runtime]\n"+
				"       magrathea install -join-file <file> -fingerprint <hex> [-join-name <name>] [-bin-dir …] [-runtime]")
			return 2
		}
		if Variant == "agent" && (*server || *edgeRole) { // release 0.33 (plan 41 §2.5)
			fmt.Fprintln(stderr, "magrathea install: the minimal build magrathea-agent has no server and no edge; "+
				"install the full build for them")
			return 2
		}
		if *fingerprint != "" {
			if _, err := hex.DecodeString(normalHex(*fingerprint)); err != nil {
				fmt.Fprintf(stderr, "magrathea install: -fingerprint %q is not hex\n", *fingerprint)
				return 2
			}
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea install: %v\n", err)
			return exitCode(err)
		}
		if err := packageRefusal(*server, *edgeRole, "install"); err != nil {
			return fail(err)
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary: sudo magrathea install"))
		}
		if _, err := exec.LookPath("systemctl"); err != nil {
			return fail(errors.New("systemctl not found: without systemd, use `sudo magrathea up`"))
		}
		// Question 312: the agent stops and starts Nebula ("disconnect", "connect") and Nebula sets the overlay DNS
		// through polkit; without the polkit daemon, systemd refuses them.
		// Before the first file: a refusal changes nothing. The edge does not use it.
		if !*edgeRole {
			present, why := polkitPresent()
			warning, err := polkitRule(*server, *withoutPolkit, present, why)
			if err != nil {
				return fail(err)
			}
			if warning != "" {
				fmt.Fprintln(stderr, "warning: "+warning)
			}
		}
		unitDir, sysusersDir, polkitDir, confDir := "/etc/systemd/system", "/etc/sysusers.d", "/etc/polkit-1/rules.d", joinConfDirs[0]
		if *runtime {
			unitDir, sysusersDir, polkitDir, confDir = "/run/systemd/system", "/run/sysusers.d", "/run/polkit-1/rules.d", joinConfDirs[1]
		}
		if home := upHomeOfCaller(); home != "" {
			if _, err := os.Stat(filepath.Join(home, upStateDir, "agent.json")); err == nil {
				fmt.Fprintf(stderr, "warning: %s has a device of `magrathea up`; do not run `up` and the units on one host\n",
					filepath.Join(home, upStateDir))
			}
		}

		// The binary.
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		if self, err = filepath.EvalSymlinks(self); err != nil {
			return fail(err)
		}
		target := filepath.Join(*binDir, "magrathea")
		if self != target {
			b, err := os.ReadFile(self)
			if err != nil {
				return fail(err)
			}
			if err := writeFile(target, b, 0o755); err != nil {
				return fail(err)
			}
		}
		// The commands, the users and the units. The files use /usr/local/bin.
		fix := func(b []byte) []byte {
			b = bytes.ReplaceAll(b, []byte("/usr/local/bin/"), []byte(*binDir+"/"))
			return bytes.ReplaceAll(b, []byte(joinConfDirs[0]+"/"), []byte(confDir+"/"))
		}
		if *edgeRole {
			return installEdge(stdout, fail, fix, unitDir, sysusersDir, confDir, *runtime)
		}
		units := roleUnits[*server]
		oneshots := oneshotUnits[*server]
		// S-56: the key protection of a device (ADR-0062) needs systemd-creds (systemd 250); without it, the units
		// load no credentials, and the agent keeps plain key files (as `keyProtection = "off"` of the NixOS module).
		if !*server {
			if ok, why := credsSupported(); !ok {
				fmt.Fprintf(stderr, "warning: %s: the device keys stay plain files (no key protection)\n", why)
				prev := fix
				fix = func(b []byte) []byte { return withoutKeyProtection(prev(b)) }
				oneshots = slices.DeleteFunc(slices.Clone(oneshots), func(u string) bool { return u == "magrathea-agent-key" })
			}
		}
		stateDir := "/var/lib/magrathea"
		if *server {
			stateDir = "/var/lib/magrathea-server"
		}
		// The overlay DNS (plans/21; on a server node: plan 26): magrathea-nebula may set the link DNS of
		// systemd-resolved.
		copies := map[string]string{"sysusers.d/magrathea.conf": filepath.Join(sysusersDir, "magrathea.conf"),
			"polkit/50-magrathea.rules": filepath.Join(polkitDir, "50-magrathea.rules")}
		// ADR-0069: the actions of the agent socket for polkit (a device; only where polkit reads them).
		if !*server {
			if _, err := os.Stat(polkitActionsDir); err == nil {
				copies["polkit/"+agentPolicy] = filepath.Join(polkitActionsDir, agentPolicy)
			} else {
				fmt.Fprintf(stderr, "warning: no %s: polkit can not decide the socket calls of other users; only root and "+
					"the groups magrathea-users and magrathea-settings use the agent\n", polkitActionsDir)
			}
		}
		for _, c := range []string{"magrathea-join", "magrathea-server-init", "magrathea-server-join"} {
			copies["bin/"+c] = filepath.Join(*binDir, c)
		}
		for _, u := range units {
			for _, ext := range []string{".service", ".path"} {
				copies["systemd/"+u+ext] = filepath.Join(unitDir, u+ext)
			}
		}
		for _, u := range oneshots {
			copies["systemd/"+u+".service"] = filepath.Join(unitDir, u+".service")
		}
		// polkitd watches only the rule directories that exist at its start: after a new directory, it must start
		// again, else it does not know the rules (question 312; the VM test plain-systemd).
		_, statErr := os.Stat(polkitDir)
		newRulesDir := errors.Is(statErr, iofs.ErrNotExist)
		for src, dst := range copies {
			b, err := iofs.ReadFile(contrib.Files, src)
			if err != nil {
				return fail(err)
			}
			mode := os.FileMode(0o644)
			if path.Dir(src) == "bin" {
				mode = 0o755
			}
			if err := writeFile(dst, fix(b), mode); err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "wrote %s\n", dst)
		}
		run := func(name string, args ...string) error {
			out, err := exec.Command(name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
			}
			return nil
		}
		if err := run("systemd-sysusers", filepath.Join(sysusersDir, "magrathea.conf")); err != nil {
			return fail(err)
		}
		// The spool folder of the automatic backups (plan 44 §3.6): the unit of the server writes into it.
		if *server {
			if err := run("install", "-d", "-o", "magrathea", "-g", "magrathea-backup", "-m", "2750", backupSpool); err != nil {
				return fail(err)
			}
		}
		// The state directory exists before the first join (the units make it too, with the same owner and mode).
		if err := run("install", "-d", "-o", "magrathea", "-g", "magrathea", "-m", "0750", stateDir); err != nil {
			return fail(err)
		}
		if err := run("systemctl", "daemon-reload"); err != nil {
			return fail(err)
		}
		// Plan 61 §5: an update from a release without the credential services-key makes it before the agent starts
		// again (the unit runs when one credential is missing; else its condition skips it).
		if slices.Contains(oneshots, "magrathea-agent-key") {
			if err := run("systemctl", "restart", "magrathea-agent-key.service"); err != nil {
				return fail(err)
			}
		}
		if newRulesDir {
			if err := run("systemctl", "try-restart", "polkit.service"); err != nil {
				fmt.Fprintf(stderr, "warning: %v: restart polkit, else it does not know the rules of %s\n", err, polkitDir)
			}
		}
		enable := []string{"enable", "--now"}
		if *runtime {
			enable = append(enable, "--runtime")
		}
		for _, u := range units {
			enable = append(enable, u+".path")
		}
		if !*server {
			enable = append(enable, "magrathea-agent.service") // plan 40: the agent before the join (the mode "not joined")
		}
		if err := run("systemctl", enable...); err != nil {
			return fail(err)
		}
		// The declarative join (plan 31, question 171): the join file (root only) and the name and the fingerprint
		// for the unit magrathea-agent-join, which joins once while the device has no state.
		if *joinFile != "" {
			b, err := os.ReadFile(*joinFile)
			if err != nil {
				return fail(err)
			}
			name := *joinName
			if name == "" {
				h, _ := os.Hostname()
				name = strings.ToLower(strings.Split(h, ".")[0])
			}
			if err := writeFile(filepath.Join(confDir, "join.mgjoin"), b, 0o600); err != nil {
				return fail(err)
			}
			env := fmt.Sprintf("MAGRATHEA_JOIN_NAME=%s\nMAGRATHEA_JOIN_FINGERPRINT=%s\n", name, normalHex(*fingerprint))
			if err := writeFile(filepath.Join(confDir, "join.env"), []byte(env), 0o600); err != nil {
				return fail(err)
			}
			args := []string{"enable", "--now"}
			if *runtime {
				args = append(args, "--runtime")
			}
			if err := run("systemctl", append(args, "magrathea-agent-join.service")...); err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "Installed a device; it joins as %s (systemctl status magrathea-agent-join).\n", name)
			return 0
		}
		if *server {
			fmt.Fprintln(stdout, "Installed a server node. Next: sudo magrathea-server-init -network <name> -owner <login> -endpoint <host>")
		} else {
			fmt.Fprintln(stdout, "Installed a device. Next: sudo magrathea-join <join file>; add CLI users with: sudo usermod -a -G magrathea-users <user>")
		}
		return 0
	}
}

// writeFile writes a file atomically (a running binary can be replaced).
func writeFile(name string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

// roleUnits are the units of a device and of a server node.
var roleUnits = map[bool][]string{false: {"magrathea-nebula", "magrathea-agent", "magrathea-wgbridge", "magrathea-services"},
	true: {"magrathea-server-nebula", "magrathea-signer", "magrathea-server", "magrathea-server-wgbridge"}}

// oneshotUnits are the units of a role without a path unit: the wrapping key of the signer (ADR-0049), the
// declarative join of a device (plan 31, question 171), the wrapping keys of the device keys (ADR-0062).
// packageUnit is a unit of the deb and rpm packages (plan 42): they have their units in /usr/lib/systemd/system.
var packageUnit = "/usr/lib/systemd/system/magrathea-agent.service"

// packageServerUnit and packageEdgeUnit are units of the packages magrathea-server and magrathea-edge (release 0.37,
// plan 42 steps h and i).
var (
	packageServerUnit = "/usr/lib/systemd/system/magrathea-server.service"
	packageEdgeUnit   = "/usr/lib/systemd/system/magrathea-edge.service"
)

// packageRefusal refuses install and uninstall on a host with a package of the role (S-106): units in /etc would
// override the units of the package, and uninstall -purge would delete its state. A server node and the edge also
// refuse a host with the package magrathea: install the package of the role (release 0.37, plan 42 steps h and i).
func packageRefusal(server, edge bool, verb string) error {
	unit, pkg := packageUnit, "magrathea"
	switch {
	case server:
		unit, pkg = packageServerUnit, "magrathea-server"
	case edge:
		unit, pkg = packageEdgeUnit, "magrathea-edge"
	}
	if _, err := os.Stat(unit); err == nil {
		return fmt.Errorf("this host has the package of Magrathea (%s): use the package manager, not `magrathea %s` "+
			"(apt remove or dnf remove; the state stays)", unit, verb)
	}
	if (server || edge) && verb == "install" {
		if _, err := os.Stat(packageUnit); err == nil {
			return fmt.Errorf("this host has the package magrathea: install the package %s (the same version), not "+
				"`magrathea install`", pkg)
		}
	}
	return nil
}

// polkitPresent tells whether the polkit daemon is on the host: systemd knows the unit polkit.service (Debian,
// Ubuntu, Fedora, NixOS). A masked unit counts as missing.
func polkitPresent() (bool, string) {
	out, err := exec.Command("systemctl", "show", "--property=LoadState", "--value", "polkit.service").Output()
	if err != nil {
		return false, "systemctl show polkit.service: " + err.Error()
	}
	if state := strings.TrimSpace(string(out)); state != "loaded" {
		return false, "polkit.service is " + state
	}
	return true, ""
}

// polkitRule decides what install does without the polkit daemon (question 312): a device refuses, unless
// -without-polkit (then a warning); a server node needs polkit only for the overlay DNS (a warning).
func polkitRule(server, withoutPolkit, present bool, why string) (string, error) {
	if present {
		return "", nil
	}
	const install = "install polkitd (Debian, Ubuntu) or polkit (Fedora)"
	if server {
		return fmt.Sprintf("no polkit daemon (%s): the server node can not set the overlay DNS in systemd-resolved; %s",
			why, install), nil
	}
	if !withoutPolkit {
		return "", fmt.Errorf("no polkit daemon (%s): the agent can not stop and start Nebula (disconnect, connect), "+
			"and Nebula can not set the overlay DNS; %s, or use -without-polkit", why, install)
	}
	return fmt.Sprintf("no polkit daemon (%s), -without-polkit: disconnect, connect and the overlay DNS do not work",
		why), nil
}

// The policy file of the agent actions and the directory where polkit reads the actions (ADR-0069).
const (
	agentPolicy      = "org.magrathea.agent.policy"
	polkitActionsDir = "/usr/share/polkit-1/actions"
)

// credsSupported reports whether this host has systemd-creds of systemd 250 or later (S-56), else the reason.
func credsSupported() (bool, string) {
	if _, err := exec.LookPath("systemd-creds"); err != nil {
		return false, "systemd-creds not found"
	}
	out, err := exec.Command("systemctl", "--version").Output()
	if err != nil {
		return false, "systemctl --version: " + err.Error()
	}
	if v := systemdVersion(string(out)); v < 250 {
		return false, fmt.Sprintf("systemd %d is older than 250", v)
	}
	return true, ""
}

// systemdVersion returns the version of the first line of `systemctl --version` ("systemd 255 (255.4-1)"; 0: unknown).
func systemdVersion(out string) int {
	f := strings.Fields(out)
	if len(f) < 2 || f[0] != "systemd" {
		return 0
	}
	v, _ := strconv.Atoi(f[1])
	return v
}

// withoutKeyProtection removes the lines of the key protection from a unit of a device (S-56).
func withoutKeyProtection(b []byte) []byte {
	var out [][]byte
	for _, l := range bytes.SplitAfter(b, []byte("\n")) {
		t := bytes.TrimSpace(l)
		if bytes.HasPrefix(t, []byte("LoadCredentialEncrypted=")) || bytes.Contains(t, []byte("magrathea-agent-key.service")) {
			continue
		}
		out = append(out, l)
	}
	return bytes.Join(out, nil)
}

var oneshotUnits = map[bool][]string{true: {"magrathea-signer-key", "magrathea-server-key"}, false: {"magrathea-agent-join", "magrathea-agent-key",
	"magrathea-hooks"}} // magrathea-hooks (plan 54): installed, not enabled

// joinConfDirs are the directories of the declarative join: of install, and of install -runtime.
var joinConfDirs = []string{"/etc/magrathea", "/run/magrathea-etc"}

// unitDirs are the directories of `install` (and of `install -runtime`).
var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system"}

// edgeInstalled reports whether the unit of the edge is installed.
func edgeInstalled() bool {
	for _, d := range unitDirs {
		if _, err := os.Stat(filepath.Join(d, "magrathea-edge.service")); err == nil {
			return true
		}
	}
	return false
}

// uninstallEdge removes the unit of the edge; the binary and the users file only without a device or a server node.
// -purge: also the state directory (the ACME account and certificates) and the user magrathea-edge. The
// configuration /etc/magrathea/edge.yaml stays.
func uninstallEdge(stdout, stderr io.Writer, binDir string, purge bool) int {
	_ = exec.Command("systemctl", "stop", "magrathea-edge.service").Run()
	for _, flagSet := range [][]string{{"disable"}, {"disable", "--runtime"}} {
		_ = exec.Command("systemctl", append(flagSet, "magrathea-edge.service")...).Run()
	}
	for _, d := range unitDirs {
		removeFile(stdout, filepath.Join(d, "magrathea-edge.service"))
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if !installed(false) && !installed(true) {
		for _, f := range []string{"magrathea-join", "magrathea-server-init", "magrathea-server-join", "magrathea"} {
			removeFile(stdout, filepath.Join(binDir, f))
		}
		for _, d := range []string{"/etc/sysusers.d", "/run/sysusers.d"} {
			removeFile(stdout, filepath.Join(d, "magrathea.conf"))
		}
	}
	if !purge {
		fmt.Fprintln(stdout, "Uninstalled the edge. /var/lib/magrathea-edge, /etc/magrathea/edge.yaml and the user stay "+
			"(sudo magrathea uninstall -edge -purge removes the state and the user).")
		return 0
	}
	if err := os.RemoveAll("/var/lib/magrathea-edge"); err != nil {
		fmt.Fprintf(stderr, "magrathea uninstall: %v\n", err)
		return exitCode(err)
	}
	fmt.Fprintln(stdout, "removed /var/lib/magrathea-edge")
	for _, c := range [][]string{{"userdel", "magrathea-edge"}, {"groupdel", "magrathea-edge"}} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			fmt.Fprintf(stderr, "%s: %v: %s\n", strings.Join(c, " "), err, bytes.TrimSpace(out))
		}
	}
	fmt.Fprintln(stdout, "/etc/magrathea/edge.yaml stays.")
	return 0
}

func installed(server bool) bool {
	for _, d := range unitDirs {
		if _, err := os.Stat(filepath.Join(d, roleUnits[server][0]+".service")); err == nil {
			return true
		}
	}
	return false
}

// uninstallMain removes an installation of `install` (question 78). It keeps the state and the users, unless
// -purge.
func uninstallMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdin := x.stdin
	stdout := x.stdout
	stderr := x.stderr
	server := fs.Bool("server", false, "remove the units of a server node (default: the units of a device)")
	binDir := fs.String("bin-dir", "/usr/local/bin", "`dir`ectory of the binary and the commands")
	purge := fs.Bool("purge", false, "also remove the state directory and the users")
	yes := fs.Bool("yes", false, "with -purge -server: do not ask for the name of the network (automation)")
	edgeRole := fs.Bool("edge", false, "remove the unit of the edge; -purge: also its state and its user")
	return func() int {
		if fs.NArg() != 0 || (*server && *edgeRole) {
			fmt.Fprintln(stderr, "usage: magrathea uninstall [-server | -edge] [-purge [-yes]] [-bin-dir /usr/local/bin]")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea uninstall: %v\n", err)
			return exitCode(err)
		}
		if err := packageRefusal(*server, *edgeRole, "uninstall"); err != nil {
			return fail(err)
		}
		if os.Geteuid() != 0 {
			return fail(errors.New("root is necessary: sudo magrathea uninstall"))
		}
		if *edgeRole {
			return uninstallEdge(stdout, stderr, *binDir, *purge)
		}
		stateDir := "/var/lib/magrathea"
		if *server {
			stateDir = "/var/lib/magrathea-server"
		}
		// A server node: the state is the network. Ask before the units stop.
		if *purge && *server && !*yes {
			if err := confirmNetworkRemoval(stateDir, stdin, stderr); err != nil {
				return fail(err)
			}
		}
		units := roleUnits[*server]
		var stop []string
		for _, u := range units {
			stop = append(stop, u+".path", u+".service") // the path units first: else they start the services again
		}
		for _, u := range oneshotUnits[*server] {
			stop = append(stop, u+".service")
		}
		_ = exec.Command("systemctl", append([]string{"stop"}, stop...)...).Run()
		for _, flagSet := range [][]string{{"disable"}, {"disable", "--runtime"}} {
			_ = exec.Command("systemctl", append(flagSet, stop...)...).Run()
		}
		for _, d := range unitDirs {
			for _, u := range units {
				for _, ext := range []string{".service", ".path"} {
					removeFile(stdout, filepath.Join(d, u+ext))
				}
			}
			for _, u := range oneshotUnits[*server] {
				removeFile(stdout, filepath.Join(d, u+".service"))
			}
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		// S-264: the kill switch, the rules of the full tunnel and the forwarding that magrathea nebula set.
		runDir := map[bool]string{false: "/run/magrathea", true: "/run/magrathea-server"}[*server]
		rctx, rcancel := deadline(30 * time.Second)
		if err := gateway.Release(rctx, gateway.Host{}, filepath.Join(runDir, gateway.MarkerFile),
			filepath.Join(runDir, gateway.StatusFile)); err != nil {
			fmt.Fprintf(stderr, "magrathea uninstall: the rules of the host stay (a reboot removes them): %v\n", err)
		}
		rcancel()
		if !*server {
			for _, d := range joinConfDirs {
				removeFile(stdout, filepath.Join(d, "join.mgjoin"))
				removeFile(stdout, filepath.Join(d, "join.env"))
			}
		}
		other := installed(!*server)    // the other role on the same host keeps the shared files
		if !other && !edgeInstalled() { // the edge uses the binary and the users file too
			for _, f := range []string{"magrathea-join", "magrathea-server-init", "magrathea-server-join", "magrathea"} {
				removeFile(stdout, filepath.Join(*binDir, f))
			}
			for _, d := range []string{"/etc/sysusers.d", "/run/sysusers.d"} {
				removeFile(stdout, filepath.Join(d, "magrathea.conf"))
			}
		}
		if !*server {
			removeFile(stdout, filepath.Join(polkitActionsDir, agentPolicy))
		}
		if !other { // both roles use the rule of the overlay DNS (plan 26)
			for _, d := range []string{"/etc/polkit-1/rules.d", "/run/polkit-1/rules.d"} {
				removeFile(stdout, filepath.Join(d, "50-magrathea.rules"))
			}
		}
		if !*purge {
			fmt.Fprintf(stdout, "Uninstalled. The state %s and the users stay (a new installation continues with them;\n"+
				"remove them with: sudo magrathea uninstall -purge%s).\n", stateDir, map[bool]string{true: " -server"}[*server])
			return 0
		}
		for _, d := range purgeFolders(stateDir, *server) {
			if err := os.RemoveAll(d); err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "removed %s\n", d)
		}
		if !other {
			for _, c := range [][]string{{"userdel", "magrathea"}, {"userdel", "magrathea-nebula"}, {"userdel", "magrathea-signer"},
				{"groupdel", "magrathea"}, {"groupdel", "magrathea-nebula"}, {"groupdel", "magrathea-users"},
				{"groupdel", "magrathea-signer"}} {
				if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
					fmt.Fprintf(stderr, "%s: %v: %s\n", strings.Join(c, " "), err, bytes.TrimSpace(out))
				}
			}
		}
		if !*server {
			fmt.Fprintln(stdout, "The device is still in the network: revoke it with: magrathea admin device revoke <name>")
		}
		if home := upHomeOfCaller(); home != "" {
			if _, err := os.Stat(filepath.Join(home, upStateDir)); err == nil {
				fmt.Fprintf(stdout, "%s (magrathea up) stays: magrathea down -purge removes it.\n", filepath.Join(home, upStateDir))
			}
		}
		return 0
	}
}

// purgeFolders are the folders that uninstall -purge deletes on Linux.
func purgeFolders(stateDir string, server bool) []string {
	if server {
		return []string{stateDir, "/var/lib/magrathea-signer"} // the keys of the node (ADR-0049)
	}
	return []string{stateDir, "/var/lib/magrathea-identity"} // the manifest chain for the backends (plan 71 §6)
}

// installEdge installs the unit of the edge (release 0.22, plan 32 §12.5): the user magrathea-edge and the unit
// magrathea-edge, enabled; it starts when /etc/magrathea/edge.yaml exists (with -runtime: /run/magrathea-etc;
// doc/admin/edge.md).
func installEdge(stdout io.Writer, fail func(error) int, fix func([]byte) []byte, unitDir, sysusersDir, confDir string,
	runtime bool) int {
	copies := map[string]string{"sysusers.d/magrathea.conf": filepath.Join(sysusersDir, "magrathea.conf"),
		"systemd/magrathea-edge.service": filepath.Join(unitDir, "magrathea-edge.service")}
	for src, dst := range copies {
		b, err := iofs.ReadFile(contrib.Files, src)
		if err != nil {
			return fail(err)
		}
		if err := writeFile(dst, fix(b), 0o644); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "wrote %s\n", dst)
	}
	for _, args := range [][]string{{"systemd-sysusers", filepath.Join(sysusersDir, "magrathea.conf")},
		{"install", "-d", "-m", "0755", confDir}, {"systemctl", "daemon-reload"}} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fail(fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out)))
		}
	}
	enable := []string{"enable"}
	if runtime {
		enable = append(enable, "--runtime")
	}
	if out, err := exec.Command("systemctl", append(enable, "magrathea-edge.service")...).CombinedOutput(); err != nil {
		return fail(fmt.Errorf("systemctl enable: %v: %s", err, bytes.TrimSpace(out)))
	}
	fmt.Fprintf(stdout, "Installed the edge. Next: write %s (doc/admin/edge.md), then: "+
		"sudo systemctl start magrathea-edge\n", filepath.Join(confDir, "edge.yaml"))
	return 0
}

// backupSpool is the spool folder of the automatic backups of a server node (contrib/systemd/magrathea-server.service).
const backupSpool = "/var/lib/magrathea-backup"
