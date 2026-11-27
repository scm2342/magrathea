package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// logFlags are the log options of the long-running commands (plans/12).
type logFlags struct{ format, level *string }

func addLogFlags(fs *flag.FlagSet) logFlags {
	return logFlags{format: fs.String("log-format", "json", "log format: json or text"),
		level: fs.String("log-level", "info", "log level: debug, info, warn or error")}
}

func (l logFlags) logger(w io.Writer) (*slog.Logger, error) {
	return telemetry.NewLogger(w, *l.format, *l.level)
}

// readToken reads a secret token from a file (empty name: no token).
func readToken(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("%s is empty", file)
	}
	return t, nil
}

const defaultAgentDir = "/var/lib/magrathea"

// agentFlags are the flags of join and agent: the NixOS module gives both the same flags (magrathea-join).
func agentFlags(fs *flag.FlagSet) (dir, socket, group, tun *string, dns *bool) {
	dir = fs.String("dir", defaultAgentDir, "state directory of the agent")
	socket = fs.String("nebula-socket", "/run/magrathea/nebula.sock", "control socket of magrathea-nebula")
	group = fs.String("nebula-socket-group", "", "group of the control socket")
	tun = fs.String("tun-dev", "mg0", "TUN device of Nebula")
	dns = fs.Bool("dns", true, "the overlay DNS: a stub resolver on the overlay addresses, port 53 (needs CAP_NET_BIND_SERVICE)")
	return
}

// joinMain enrolls this device: magrathea join [-name <device>] [-yes] <file | MGJ1:… | https://…/j#v1.…>.
func joinMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir, socket, group, tun, dns := agentFlags(fs)
	name := fs.String("name", "", "name of this device (DNS label; default: the host name)")
	yes := fs.Bool("yes", false, "confirm the network without a question (only for automation)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: magrathea join [-name <device>] [-yes] <join file | MGJ1 text | join link>")
		return 2
	}
	text := fs.Arg(0)
	if !strings.HasPrefix(text, "MGJ1:") && !strings.HasPrefix(text, "https://") {
		b, err := os.ReadFile(text)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea join: %v\n", err)
			return 1
		}
		text = string(b)
	}
	if *name == "" {
		h, _ := os.Hostname()
		*name = strings.ToLower(strings.Split(h, ".")[0])
	}
	a := agent.New(agent.Options{Dir: *dir, NebulaSocket: *socket, NebulaGroup: *group, TunDev: *tun, NoDNS: !*dns,
		Log: slog.New(slog.NewTextHandler(stderr, nil))})
	in := bufio.NewReader(stdin)
	confirm := func(c agent.Confirmation) bool {
		fmt.Fprintf(stdout, "Network:      %s\nFingerprint:  %x\n", c.NetworkName, c.Fingerprint)
		if c.RootKey != nil {
			fmt.Fprintf(stdout, "Offline root: %x (the root confirmed the node)\n", c.RootKey)
		} else {
			fmt.Fprintln(stdout, "Offline root: none (compare the fingerprint with the administrator)")
		}
		if *yes {
			return true
		}
		fmt.Fprint(stdout, "Join this network? [y/N] ")
		line, _ := in.ReadString('\n')
		return strings.TrimSpace(strings.ToLower(line)) == "y"
	}
	resp, err := a.Join(context.Background(), text, *name, runtime.GOOS, confirm)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea join: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Enrolled as %s (%s). State: %s. Verification code: %s\n", *name, resp.GetDeviceId(),
		strings.ToLower(strings.TrimPrefix(resp.GetState().String(), "DEVICE_STATE_")), resp.GetVerificationCode())
	return 0
}

// agentMain runs the control loop: magrathea agent [-dir …].
func agentMain(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir, socket, group, tun, dns := agentFlags(fs)
	agentSocket := fs.String("socket", defaultSocket, "agent socket for local frontends (empty: none)")
	socketGroup := fs.String("socket-group", "", "group of the users that can use the agent socket")
	settingsGroup := fs.String("settings-group", "", "group of the users that can change the settings of this host through the socket (root and the user of the agent can always)")
	logFlags := addLogFlags(fs)
	metrics := fs.String("metrics-listen", "127.0.0.1:9465", "address of /metrics, /healthz and /readyz (empty: none)")
	deadMan := fs.Duration("dead-man", agent.DefaultDeadMan, "time in which a new configuration must reach a node through the overlay")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log, err := logFlags.logger(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea agent: %v\n", err)
		return 2
	}
	agent.Version = Version
	reg := telemetry.NewRegistry()
	a := agent.New(agent.Options{Dir: *dir, NebulaSocket: *socket, NebulaGroup: *group, TunDev: *tun, Log: log,
		SocketPath: *agentSocket, SocketGroup: *socketGroup, SettingsGroup: *settingsGroup, Registry: reg, DeadMan: *deadMan, NoDNS: !*dns})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *metrics != "" {
		// Local only by default (plans/12).
		go func() {
			if err := telemetry.Serve(ctx, *metrics, telemetry.Handler(reg, a.Ready, ""), log); err != nil {
				log.Error("metrics endpoint", "error", err)
			}
		}()
	}
	if err := a.Run(ctx); err != nil {
		log.Error("agent stopped", "error", err)
		return 1
	}
	return 0
}
