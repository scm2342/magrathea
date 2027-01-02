// Command magrathea is the single binary of Magrathea (plans/04). Subcommands: refer to usage.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/notices"
)

// stdin is the input of interactive commands (tests replace it).
var stdin io.Reader = os.Stdin

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

// nebulaVersion is the version of the embedded Nebula module, from the build information (go.mod).
var nebulaVersion = func() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/slackhq/nebula" {
				return strings.TrimPrefix(dep.Version, "v")
			}
		}
	}
	return "unknown"
}()

func main() {
	startParentWatch()                           // S-371
	if code, ok := runService(os.Args[1:]); ok { // Windows: a service of the SCM (plan 52 §4)
		os.Exit(code)
	}
	os.Exit(run(programArgs(os.Args[0], os.Args[1:]), os.Stdout, os.Stderr))
}

// nmPluginProgram is the name of the link that the .name file of NetworkManager starts (release 0.36, ADR-0072):
// NetworkManager gives no arguments, so the name of the program selects the command nm-plugin.
const nmPluginProgram = "nm-magrathea-service"

// programArgs are the arguments of the command tree: the link nm-magrathea-service runs `magrathea nm-plugin`.
func programArgs(argv0 string, args []string) []string {
	if filepath.Base(argv0) == nmPluginProgram {
		return append([]string{"nm-plugin"}, args...)
	}
	return args
}

func run(args []string, stdout, stderr io.Writer) int {
	return commands().exec("magrathea", args, cmdIO{stdin: stdin, stdout: stdout, stderr: stderr})
}

// commands is the command tree (command.go); a new tree for each run, so that the commands can keep state in their
// closures.
func commands() *command {
	root := &command{name: "magrathea", setup: func(fs *flag.FlagSet, x cmdIO) func() int {
		version := fs.Bool("version", false, "print the version (the same as magrathea version)")
		return func() int {
			if *version {
				printVersion(x.stdout)
				return 0
			}
			if fs.NArg() == 0 {
				usage(x.stderr)
				return 2
			}
			return next
		}
	}}
	var b strings.Builder
	usage(&b)
	root.usage = b.String()
	root.subs = []*command{
		leaf("nebula", func(fs *flag.FlagSet, _ cmdIO) func() int { return nebularun.Setup(fs, nebulaVersion) }),
		{name: "join", setup: joinMain, args: argFile, usage: joinUsage},
		{name: "agent", setup: agentMain, values: logValues},
		{name: "up", setup: upMain, args: argFile, usage: upUsage},
		{name: "down", setup: downMain, usage: downUsage},
		leaf("service", serviceMain),
		{name: "status", setup: statusMain, usage: statusUsage},
		{name: "connect", setup: switchMain(true), usage: connectUsage},
		{name: "disconnect", setup: switchMain(false), usage: disconnectUsage},
		{name: "forget", setup: forgetMain, usage: forgetUsage},
		deviceCommand(),
		{name: "hooks", setup: hooksMain, values: logValues},
		gatewayCommand(),
		wgbridgeCommand(),
		servicesCommand(),
		workloadCommand(),
		exitCommand(),
		tunnelCommand(),
		settingsCommand(),
		{name: "install", setup: installMain, usage: installUsage},
		{name: "uninstall", setup: uninstallMain, usage: uninstallUsage},
		leaf("version", func(_ *flag.FlagSet, x cmdIO) func() int {
			return func() int { printVersion(x.stdout); return 0 }
		}),
		leaf("licenses", func(_ *flag.FlagSet, x cmdIO) func() int {
			return func() int { fmt.Fprint(x.stdout, notices.Text()); return 0 }
		}),
		{name: "help", raw: true, setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			return func() int {
				if fs.NArg() == 0 {
					usage(x.stdout)
					return 0
				}
				t := commands() // magrathea help <command>: <command> -h
				return t.exec("magrathea", helpArgs(t, fs.Args()), x)
			}
		}},
	}
	// The commands that the minimal build magrathea-agent does not have (release 0.33, plan 41 §2.5, ADR-0067).
	root.subs = append(root.subs, fullCommands()...)
	addValues(root)
	markNoJSON(root)
	return root
}

// printVersion is the output of magrathea version.
func printVersion(w io.Writer) {
	fmt.Fprintf(w, "magrathea %s (nebula %s)%s\n", Version, nebulaVersion, variantText)
}

// helpArgs are the arguments of magrathea help <command words>: the words of the commands, then -h (the other
// words are for the function of the command, for example magrathea help exit use).
func helpArgs(root *command, words []string) []string {
	c, n := root, 0
	for n < len(words) {
		s := c.sub(words[n])
		if s == nil || !s.runs() {
			break
		}
		c, n = s, n+1
	}
	if n == 0 {
		return append(slices.Clone(words[:1]), "-h") // an unknown command: its error
	}
	return append(slices.Clone(words[:n]), "-h")
}

// logValues are the values of the flags of addLogFlags.
var logValues = map[string][]string{"log-format": {"json", "text"}, "log-level": {"debug", "info", "warn", "error"}}

func usage(w io.Writer) {
	if Variant == "agent" { // the minimal build: only its commands (plan 41 §2.5)
		var b strings.Builder
		fullUsage(&b)
		fmt.Fprint(w, agentUsage(b.String()))
		return
	}
	fullUsage(w)
}

// agentUsage keeps the lines of the commands of the minimal build (and their continuation lines).
func agentUsage(text string) string {
	keep := map[string]bool{}
	for _, n := range []string{"nebula", "join", "agent", "up", "down", "service", "status", "connect", "disconnect", "forget", "device", "exit",
		"tunnel", "settings", "hooks", "gateway", "wgbridge", "services", "workload", "install", "uninstall", "version", "licenses", "help"} {
		keep[n] = true
	}
	var out []string
	drop := false
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		switch {
		case strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && len(f) > 0:
			drop = !keep[f[0]]
		case !strings.HasPrefix(l, "   "):
			drop = false
		}
		if !drop {
			out = append(out, l)
		}
	}
	text = strings.Join(dropEmptySections(out), "\n")
	text = strings.NewReplacer(" [-server | -edge] [-without-polkit]:", " [-without-polkit]:", " [-server | -edge] [-purge]:",
		" [-purge]:").Replace(text) // no server and no edge here
	return text + "\nThis is the minimal build magrathea-agent: the full build has the server, the admin commands, " +
		"the TUI, the web GUI, the tray and MCP.\n"
}

// dropEmptySections removes the heading of a section (a line without an indent that ends with ":") that has no
// command left, and the empty line after it.
func dropEmptySections(lines []string) []string {
	var out []string
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if l != "" && !strings.HasPrefix(l, " ") && strings.HasSuffix(l, ":") &&
			(i+1 == len(lines) || !strings.HasPrefix(lines[i+1], "  ")) {
			if i+1 < len(lines) && lines[i+1] == "" {
				i++
			}
			continue
		}
		out = append(out, l)
	}
	return out
}

func fullUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: magrathea <command> [flags]
magrathea <command> -h (or magrathea help <command>) shows the help of a command.

This device (the commands that need the agent socket work in both modes: with systemd and with magrathea up):
  status     the state of this device
  connect    connect this device again after a disconnect (needs the agent socket)
  disconnect stop Nebula of this device until magrathea connect; the agent stays silent
  exit       the exit node of this device: exit, exit use <name>|off|default (needs the agent socket)
  settings   the client settings of this device: settings, settings set|reset|advanced (needs the agent socket)
  tunnel     close a tunnel of this device: tunnel close <peer> | tunnel close -all (needs the agent socket)
  debug      the debug mode of this device: debug on|off|status|grant (needs the agent socket)
  consent    the documents of the network and the grants of this device: list, show, accept, withdraw
  reports    the reporting grant of this device: what it sends, accept, withdraw (needs the agent socket); sent,
             reads (who read the values of your devices), export
  wireguard  your WireGuard peers (a phone or a computer with the WireGuard app): list, create, config, renew, rekey,
             revoke
  forget     leave the network: the device revokes itself, then the agent deletes its state
  device     device prove: the proof of the ID of this device for another system, with your consent (needs the agent
             socket)
  tray       the desktop app: a tray icon with a menu, notifications, the web GUI as its window
  gui        the local web GUI in the browser (on localhost only): this device and all admin pages
  tui        the terminal frontend: this device, and the daily administration (needs a terminal)

Join and run this device:
  join       enroll this device with a join file, MGJ1 text or join link
  up         sudo magrathea up [<join file | MGJ1 text>]: join if necessary, run Nebula and the agent until Ctrl-C
  down       stop magrathea up
  service    magrathea service: the agent and Nebula of a device without systemd (OpenRC on Alpine, launchd on macOS,
             rc.d on OpenBSD and FreeBSD; root; on Windows the service Magrathea of LocalSystem)
  install    sudo magrathea install [-server | -edge] [-without-polkit]: users, units and the commands magrathea-join,
             magrathea-server-init, magrathea-server-join (systemd); on Windows: magrathea install in a terminal as
             administrator, without flags (the two services)
  uninstall  sudo magrathea uninstall [-server | -edge] [-purge]: remove the installation (-purge: also the state, the
             users; on Windows in a terminal as administrator)
  agent      run the agent of this device
  nebula     run the Nebula data plane (-config <file>), or control it (-config <file> ctl <command>)
  hooks      run the local hooks of the host admin (/etc/magrathea/hooks.d) at the events of the agent (root);
             -print shows the event of the current state
  gateway    the firewall of this host as a gateway or an exit node: gateway rules [-mode protect|managed] |
             gateway check | gateway release
  wgbridge   run the WireGuard bridges of this host (the unit magrathea-wgbridge): wgbridge supervise
  services   run the proxies of the services of this device (the unit magrathea-services): services supervise
  workload   run an instance of a workload class with a process of an executable for each connection (Linux):
             workload run -join-file <file> -state-dir <dir> -port <port> -- <executable> | workload leave

Administration (with the key of this device and a login):
  login      log in with password and TOTP (or -recovery, or -idp <name>)
  logout     end the session of this user on this device
  whoami     the user of the session, and its roles
  credential setup|password|totp|recovery: set the own credentials
  admin      the administration: tokens, users, devices, policy, routes, settings and more
  change     list, show, approve and reject change sets; list and roll back revisions
  config     the network configuration as a file: export, plan, propose, status, withdraw, manage
  gatekeeper the client of a gatekeeper (a token MGK1:…): verdict, sync, verdicts, scope, presence, show,
             chain, verify-proof
  monitor    the telemetry of all server nodes: logs, traces, top, serve (Prometheus)
  mcp        the MCP server for an AI tool through stdio (-local: only this device, without a login)
  root       init|pub|sign: the offline root key on the machine of the admin (not on a server node)

Server nodes:
  server     init|prepare-join|join|revoke-local|recover|rejoin|run: make a network, add a node, run the node
  signer     the process with the keys of a server node: its socket for magrathea server run -signer-socket
  edge       the public component of an organization (-config <file>): discovery, the relay to the nodes
  k8s        operator|proxy -config <file>: the operator of a Kubernetes cluster, the proxy of a Service (in pods)
  backup     backup verify -fingerprint <fingerprint> <file>: check a backup file of the network

Other:
  docs       the user documentation: the pages, docs <page>, docs -out <dir> (Markdown files)
  completion bash|zsh|fish: print the shell completion script (for example: source <(magrathea completion bash))
  version    print the version (also magrathea -version)
  licenses   print the licenses of the other software in this binary (the Go standard library and the Go modules)
  help       help <command>: the help of a command
`)
}
