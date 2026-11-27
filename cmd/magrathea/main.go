// Command magrathea is the single binary of Magrathea (plans/04). Subcommands: refer to usage.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/scm2342/magrathea/internal/nebularun"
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
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "nebula":
		return nebularun.Main(args[1:], nebulaVersion)
	case "server":
		return serverMain(args[1:], stdin, stdout, stderr)
	case "join":
		return joinMain(args[1:], stdin, stdout, stderr)
	case "agent":
		return agentMain(args[1:], stderr)
	case "admin":
		return adminMain(args[1:], stdout, stderr)
	case "tui":
		return tuiMain(args[1:], stderr)
	case "gui":
		return guiMain(args[1:], stdout, stderr)
	case "mcp":
		return mcpMain(args[1:], stderr)
	case "monitor":
		return monitorMain(args[1:], stdout, stderr)
	case "change":
		return changeMain(args[1:], stdout, stderr)
	case "up":
		return upMain(args[1:], stdin, stdout, stderr)
	case "down":
		return downMain(args[1:], stdout, stderr)
	case "status":
		return statusMain(args[1:], stdout, stderr)
	case "exit":
		return exitMain(args[1:], stdout, stderr)
	case "settings":
		return settingsMain(args[1:], stdin, stdout, stderr)
	case "install":
		return installMain(args[1:], stdout, stderr)
	case "uninstall":
		return uninstallMain(args[1:], stdin, stdout, stderr)
	case "login", "logout", "whoami", "credential":
		return authMain(args[0], args[1:], stdin, stdout, stderr)
	case "completion":
		return completionMain(args[1:], stdout, stderr)
	case "__complete": // hidden: the completion scripts call it
		return completeMain(args[1:], stdout)
	case "version":
		fmt.Fprintf(stdout, "magrathea %s (nebula %s)\n", Version, nebulaVersion)
		return 0
	case "help", "-h", "-help", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "magrathea: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: magrathea <command> [flags]

Commands for a device without systemd units (end-user mode):
  up        sudo magrathea up [<join file | MGJ1 text>]: join if necessary, run Nebula and the agent until Ctrl-C
  down      stop magrathea up
  status    the state of this device (both modes)
  exit      the exit node of this device: exit, exit use <name>|off|default (needs the agent socket)
  settings  the client settings of this device: settings, settings set|reset|advanced (needs the agent socket)

Installation with systemd:
  install   sudo magrathea install [-server]: users, units and the commands magrathea-join, magrathea-server-init, magrathea-server-join
  uninstall sudo magrathea uninstall [-server] [-purge]: remove the installation (-purge: also the state, the users)

Commands:
  nebula    run the Nebula data plane (-config <file>), or control it (-config <file> ctl <command>)
  server    init: make a network with this node; run: run the node
  join      enroll this device with a join file, MGJ1 text or join link
  agent     run the agent of this device
  admin     administration with the key of this device (tokens, profiles, devices, policy); needs a login
  credential setup|password|totp|recovery: set the own credentials
  login     log in with password and TOTP (or -recovery); logout, whoami
  change    list, show, approve and reject change sets; list and roll back revisions
  tui       the terminal frontend: this device, and the daily administration (needs a terminal)
  gui       the local web GUI in the browser (on localhost only): this device, add a device
  mcp       the MCP server for an AI tool through stdio (-local: only this device, without a login)
  monitor   the telemetry of all server nodes: logs, top, serve (Prometheus)
  completion bash|zsh|fish: print the shell completion script (for example: source <(magrathea completion bash))
  version   print the version
`)
}
