package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/hint"

	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/devservice/runner"
	"github.com/scm2342/magrathea/internal/nebularun"
)

// servicesCommand is magrathea services (plan 61 §8): the services of this device. The unit magrathea-services runs
// `supervise`; it starts `run` for each service. The command is not `service`: that is the supervisor of a device
// without systemd.
func servicesCommand() *command {
	c := group("services", leaf("list", servicesListMain), leaf("backend", servicesBackendMain),
		leaf("supervise", servicesSuperviseMain), leaf("run", servicesRunMain))
	c.usage = "usage: magrathea services list | backend <service> <port>=<backend> | supervise | run\n" +
		"  list       the services of this device, their ports with the local backends, and their state\n" +
		"  backend    set the local backend of a port of a service (127.0.0.0/8 or ::1 with a port); " +
		"<port>= sets the default\n" +
		"  supervise  run the proxies of the services of this device: one process for each service (the unit " +
		"magrathea-services)\n" +
		"  run        run the proxy of one service (supervise starts it and gives it the configuration)\n"
	return c
}

func servicesSuperviseMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", "/var/lib/magrathea", "the data `directory` of the agent")
	noLandlock := fs.Bool("without-landlock", false, "run the proxies also on a kernel without Landlock (each proxy "+
		"process can then read the files of the unit, for example the keys of the other services)")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea services supervise [-dir <dir>] [-without-landlock]")
			return 2
		}
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services supervise:", err)
			return 1
		}
		// R-06 of plan 61: the keys of the services are encrypted with services-key; without the credentials of a
		// unit, plain files.
		var wrap []byte
		if cred := os.Getenv("CREDENTIALS_DIRECTORY"); cred != "" {
			if wrap, err = os.ReadFile(filepath.Join(cred, devservice.CredServicesKey)); err != nil {
				fmt.Fprintln(x.stderr, "magrathea services supervise: the credential:", err)
				return 1
			}
		}
		var args []string
		if *noLandlock {
			args = append(args, "-without-landlock")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		err = runner.Supervise(ctx, runner.SuperviseOptions{DataDir: *dir, ConfigDir: filepath.Join(*dir, "current"),
			KeysDir: filepath.Join(*dir, devservice.KeysDir), WrapKey: wrap, Exe: exe, RunArgs: args,
			Log: nebularun.NewLogger(x.stdout)})
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services supervise:", err)
			return 1
		}
		return 0
	}
}

func servicesRunMain(fs *flag.FlagSet, x cmdIO) func() int {
	noLandlock := fs.Bool("without-landlock", false, "run also on a kernel without Landlock")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea services run [-without-landlock] (the configuration on the standard input)")
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		err := runner.Run(ctx, x.stdin, runner.Options{Build: nebulaVersion, Log: nebularun.NewLogger(x.stdout),
			WithoutLandlock: *noLandlock})
		switch {
		case errors.Is(err, runner.ErrRestart):
			fmt.Fprintln(x.stderr, "magrathea services run:", err)
			return runner.ExitRestart
		case err != nil:
			fmt.Fprintln(x.stderr, "magrathea services run:", err)
			return 1
		}
		return 0
	}
}

// backendWarning is the warning of plan 61 §12: the backend sees each connection from a loopback address.
const backendWarning = "warning: the backend sees each connection of the service from a loopback address. A program " +
	"that trusts local connections (for example a database with trust for 127.0.0.1, or an admin page for the local " +
	"host) then trusts each client that the policy admits to the service.\n"

// servicesSocket dials the agent socket for a local command of the services.
func servicesSocket(ctx context.Context, flagValue string, x cmdIO, verb string) (*devclient.Socket, bool) {
	path := frontendSocket(flagValue)
	s, err := devclient.DialSocket(ctx, path)
	if err != nil {
		fmt.Fprintf(x.stderr, "magrathea services %s: agent socket %s: %v (is the agent running, and %s?)\n", verb, path,
			err, hint.AgentUsers)
		return nil, false
	}
	return s, true
}

func servicesListMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea services list [-socket <agent socket>]")
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "list")
		if !ok {
			return 1
		}
		resp, err := s.Local().ListServices(ctx, connect.NewRequest(&localv1.ListServicesRequest{}))
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services list:", err)
			return 1
		}
		if len(resp.Msg.GetServices()) == 0 {
			fmt.Fprintln(x.stdout, "This device has no service.")
			return 0
		}
		w := tabwriter.NewWriter(x.stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SERVICE\tNAME\tADDRESS\tSTATE\tPORTS\tEND")
		for _, sv := range resp.Msg.GetServices() {
			var ports []string
			for _, p := range sv.GetPorts() {
				be := p.GetBackend()
				if p.GetDefaultBackend() {
					be += " (default)"
				}
				ports = append(ports, fmt.Sprintf("%d→%s", p.GetPort(), be))
			}
			end := "-"
			if sv.GetEndMs() > 0 {
				end = time.UnixMilli(sv.GetEndMs()).Format(time.RFC3339)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", sv.GetName(), sv.GetCertName(), sv.GetIp4(), sv.GetState(),
				strings.Join(ports, ", "), end)
		}
		_ = w.Flush()
		return 0
	}
}

func servicesBackendMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		usage := func() int {
			fmt.Fprintln(x.stderr, "usage: magrathea services backend [-socket <agent socket>] <service> <port>=<backend>")
			return 2
		}
		if fs.NArg() != 2 {
			return usage()
		}
		port, backend, ok := strings.Cut(fs.Arg(1), "=")
		p, err := strconv.ParseUint(port, 10, 16)
		if !ok || err != nil || p == 0 {
			return usage()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // a password dialog of polkit
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "backend")
		if !ok {
			return 1
		}
		if _, err := s.Local().SetServiceBackend(ctx, connect.NewRequest(&localv1.SetServiceBackendRequest{
			Name: fs.Arg(0), Port: uint32(p), Backend: backend})); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services backend:", err)
			return 1
		}
		if backend == "" {
			fmt.Fprintf(x.stdout, "Port %d of %s goes to the default backend (the same port on 127.0.0.1).\n", p, fs.Arg(0))
		} else {
			fmt.Fprintf(x.stdout, "Port %d of %s goes to %s.\n", p, fs.Arg(0), backend)
		}
		fmt.Fprint(x.stderr, backendWarning)
		return 0
	}
}
