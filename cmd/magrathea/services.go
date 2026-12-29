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

	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/devservice/runner"
	"github.com/scm2342/magrathea/internal/nebularun"
)

// servicesCommand is magrathea services (plan 61 §8): the services of this device. The unit magrathea-services runs
// `supervise`; it starts `run` for each service. The command is not `service`: that is the supervisor of a device
// without systemd.
func servicesCommand() *command {
	c := group("services", leaf("list", servicesListMain), leaf("publish", servicesPublishMain),
		leaf("stop", servicesStopMain), leaf("start", servicesStartMain), leaf("remove", servicesRemoveMain),
		leaf("backend", servicesBackendMain), leaf("allow", servicesAllowMain), leaf("identity", servicesIdentityMain),
		leaf("supervise", servicesSuperviseMain), leaf("run", servicesRunMain))
	c.usage = "usage: magrathea services list | publish -name <service> -port <ports> -to <audience> [-for <time>] " +
		"[-zone <names>] | stop <service> | start [-for <time>] <service> | remove <service> | " +
		"backend <service> <port>=<backend> | allow -ports <ranges> -to <audience> -until <time> | allow -clear | " +
		"identity <service> | supervise | run\n" +
		"  list       the services of this device, their ports with the local backends, and their state; the " +
		"pre-approval\n" +
		"  publish    publish or change a service of this device inside the offer\n" +
		"  stop       stop a service of this device (its name and its address stay reserved)\n" +
		"  start      start a stopped service again, with a new end\n" +
		"  remove     remove a service of this device\n" +
		"  backend    set the local backend of a port of a service (127.0.0.0/8 or ::1 with a port, " +
		"unix:<path>: a unix socket that gets the identity of the caller, or signed:<address>: a TCP address that gets " +
		"the signed identity); <port>= removes it (the port is closed)\n" +
		"  allow      the pre-approval: inside it, publish and start do not ask for the password\n" +
		"  identity   what the reader of a backend with the identity needs: the network, the service, the " +
		"destinations; for unix: the sender; for signed: the file of the manifest chain\n" +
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
			return exitCode(err)
		}
		// R-06 of plan 61: the keys of the services are encrypted with services-key; without the credentials of a
		// unit, plain files.
		var wrap []byte
		if cred := os.Getenv("CREDENTIALS_DIRECTORY"); cred != "" {
			if wrap, err = os.ReadFile(filepath.Join(cred, devservice.CredServicesKey)); err != nil {
				fmt.Fprintln(x.stderr, "magrathea services supervise: the credential:", err)
				return exitCode(err)
			}
		}
		var args []string
		if *noLandlock {
			args = append(args, "-without-landlock")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		status, _, _ := strings.Cut(os.Getenv("RUNTIME_DIRECTORY"), ":") // S-430: the state of each proxy
		err = runner.Supervise(ctx, runner.SuperviseOptions{DataDir: *dir, ConfigDir: filepath.Join(*dir, "current"),
			KeysDir: filepath.Join(*dir, devservice.KeysDir), StatusDir: status, WrapKey: wrap, Exe: exe, RunArgs: args,
			Log: nebularun.NewLogger(x.stdout)})
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services supervise:", err)
			return exitCode(err)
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
			return exitCode(err)
		}
		return 0
	}
}

// backendWarning is the warning of plan 61 §12: the backend sees each connection from a loopback address.
const backendWarning = "warning: the backend sees each connection of the service from a loopback address. A program " +
	"that trusts local connections (for example a database with trust for 127.0.0.1, or an admin page for the local " +
	"host) then trusts each client that the policy admits to the service.\n"

// unixBackendNote is the note of plan 64 §4 for a backend on a unix socket.
const unixBackendNote = "note: the backend on the unix socket gets the PROXY protocol header with the identity of the " +
	"caller. It must admit only connections of the user magrathea-services (id -u magrathea-services), and the " +
	"listener of the socket must be the recorded owner (magrathea services list).\n"

// signedBackendNote is the note of plan 71 §5 for a TCP backend with the signed identity.
const signedBackendNote = "note: the backend gets the PROXY protocol header with the signed identity of the caller. " +
	"Each local program can connect to the port: the backend must verify the signature, the destination and the time " +
	"of its start (magrathea services identity %s prints the values). Nobody checks the owner of the port: while the " +
	"backend does not run, another local program can take the port and gets the connections and the identities of " +
	"the callers. A unix socket does not have this problem.\n"

// servicesSocket dials the agent socket for a local command of the services.
func servicesSocket(ctx context.Context, flagValue string, x cmdIO, verb string) (*devclient.Socket, bool) {
	path := frontendSocket(flagValue)
	s, err := devclient.DialSocket(ctx, path)
	if err != nil {
		fmt.Fprintf(x.stderr, "magrathea services %s: %v\n", verb, socketErr(path, err))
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
		ctx, cancel := deadline(30 * time.Second)
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "list")
		if !ok {
			return 1
		}
		resp, err := s.Local().ListServices(ctx, connect.NewRequest(&localv1.ListServicesRequest{}))
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services list:", err)
			return exitCode(err)
		}
		printPublished(x, resp.Msg)
		if len(resp.Msg.GetServices()) == 0 {
			if len(resp.Msg.GetPublished()) == 0 {
				fmt.Fprintln(x.stdout, "This device has no service.")
			}
			return 0
		}
		fmt.Fprintln(x.stdout, "Active on this device:")
		w := tabwriter.NewWriter(x.stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SERVICE\tNAME\tADDRESS\tSTATE\tPORTS\tEND")
		for _, sv := range resp.Msg.GetServices() {
			var ports []string
			for _, p := range sv.GetPorts() {
				be := p.GetBackend()
				if p.GetNoBackend() {
					be = "(no backend: the port is closed)"
				} else if p.GetUnix() {
					be += fmt.Sprintf(" (owner uid %d)", p.GetOwnerUid())
				} else if p.GetSigned() {
					be += " (identity: " + p.GetSignedState() + ")"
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
		ctx, cancel := deadline(2 * time.Minute) // a password dialog of polkit
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "backend")
		if !ok {
			return 1
		}
		if _, err := s.Local().SetServiceBackend(ctx, connect.NewRequest(&localv1.SetServiceBackendRequest{
			Name: fs.Arg(0), Port: uint32(p), Backend: backend})); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services backend:", err)
			return exitCode(err)
		}
		if backend == "" {
			fmt.Fprintf(x.stdout, "Port %d of %s has no backend: the proxy does not open it.\n", p, fs.Arg(0))
		} else {
			fmt.Fprintf(x.stdout, "Port %d of %s goes to %s.\n", p, fs.Arg(0), backend)
		}
		if devservice.IsUnix(backend) {
			fmt.Fprint(x.stderr, unixBackendNote)
		} else if devservice.IsSigned(backend) {
			fmt.Fprintf(x.stderr, signedBackendNote, fs.Arg(0))
		} else {
			fmt.Fprint(x.stderr, backendWarning)
		}
		return 0
	}
}

// splitList splits a list separated by commas; empty elements are removed (also used by the admin commands).
func splitList(v string) []string {
	var out []string
	for p := range strings.SplitSeq(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func servicesPublishMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	name := fs.String("name", "", "the `name` of the service (a DNS label)")
	portList := fs.String("port", "", "the TCP `ports`, separated by commas; <port>=<backend> sets the local backend "+
		"(127.0.0.0/8 or ::1 with a port; the default is the same port on 127.0.0.1)")
	to := fs.String("to", "", "the `audience`, separated by commas: groups of the offer, and own (the other devices of "+
		"the same user)")
	life := fs.String("for", "", "the `time` until the end, for example 8h or 7d (default: the lifetime of the offer, "+
		"or the end of the pre-approval)")
	zone := fs.String("zone", "", "the `names` directly in the zone, separated by commas (inside the patterns of the "+
		"offer at once, else after an approval)")
	return func() int {
		usage := func(err error) int {
			if err != nil {
				fmt.Fprintln(x.stderr, "magrathea services publish:", err)
			}
			fmt.Fprintln(x.stderr, "usage: magrathea services publish [-socket <agent socket>] -name <service> "+
				"-port <port>[=<backend>],... -to <group>|own,... [-for <time>] [-zone <name>,...]")
			return 2
		}
		if fs.NArg() != 0 || *name == "" {
			return usage(nil)
		}
		ports, backends, err := devservice.ParsePorts(*portList)
		if err != nil {
			return usage(err)
		}
		groups, own := devservice.ParseAudience(*to)
		if len(groups) == 0 && !own {
			return usage(errors.New("-to is necessary"))
		}
		lifetime, err := devservice.ParseLifetime(*life)
		if err != nil {
			return usage(err)
		}
		ctx, cancel := deadline(2 * time.Minute) // a password dialog of polkit
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "publish")
		if !ok {
			return 1
		}
		resp, err := s.Local().PublishService(ctx, connect.NewRequest(&localv1.PublishServiceRequest{Name: *name,
			Ports: ports, Groups: groups, ZoneNames: splitList(*zone), Backends: backends, Own: own,
			LifetimeMs: lifetime.Milliseconds()}))
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services publish:", err)
			return exitCode(err)
		}
		if resp.Msg.GetState() == "pending" {
			fmt.Fprintf(x.stdout, "The service %s (%s) waits for an approver of the network. Its name and its "+
				"address are reserved.\n", *name, resp.Msg.GetServiceId())
		} else {
			fmt.Fprintf(x.stdout, "The service %s (%s) is %s%s. magrathea services list shows its state on this "+
				"device.\n", *name, resp.Msg.GetServiceId(), resp.Msg.GetState(), untilText(resp.Msg.GetEndMs()))
		}
		fmt.Fprint(x.stderr, backendWarning)
		return 0
	}
}

func servicesRemoveMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		if fs.NArg() != 1 {
			fmt.Fprintln(x.stderr, "usage: magrathea services remove [-socket <agent socket>] <service>")
			return 2
		}
		ctx, cancel := deadline(2 * time.Minute)
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "remove")
		if !ok {
			return 1
		}
		if _, err := s.Local().RemoveService(ctx, connect.NewRequest(&localv1.RemoveServiceRequest{
			Name: fs.Arg(0)})); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services remove:", err)
			return exitCode(err)
		}
		fmt.Fprintf(x.stdout, "The service %s is removed.\n", fs.Arg(0))
		return 0
	}
}

// untilText is " until <end>" (empty without an end).
func untilText(endMs int64) string {
	if endMs <= 0 {
		return ""
	}
	return " until " + time.UnixMilli(endMs).Format(time.RFC3339)
}

// audienceText is the audience of a service or of the pre-approval: own first, then the groups.
func audienceText(own bool, groups []string) string {
	if own {
		groups = append([]string{"own"}, groups...)
	}
	return strings.Join(groups, ",")
}

// printPublished shows the services that this device published (also stopped and pending ones) and the pre-approval.
func printPublished(x cmdIO, m *localv1.ListServicesResponse) {
	if len(m.GetPublished()) > 0 {
		fmt.Fprintln(x.stdout, "Published by this device:")
		w := tabwriter.NewWriter(x.stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SERVICE\tSTATE\tPORTS\tAUDIENCE\tEND")
		for _, p := range m.GetPublished() {
			var ports []string
			for _, n := range p.GetPorts() {
				ports = append(ports, strconv.FormatUint(uint64(n), 10))
			}
			end := "-"
			if p.GetEndMs() > 0 {
				end = time.UnixMilli(p.GetEndMs()).Format(time.RFC3339)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.GetName(), p.GetState(), strings.Join(ports, ","),
				audienceText(p.GetOwn(), p.GetGroups()), end)
		}
		_ = w.Flush()
	}
	if al := m.GetAllow(); al != nil {
		var ranges []string
		for _, r := range al.GetPorts() {
			if r.GetFrom() == r.GetTo() {
				ranges = append(ranges, strconv.FormatUint(uint64(r.GetFrom()), 10))
			} else {
				ranges = append(ranges, fmt.Sprintf("%d-%d", r.GetFrom(), r.GetTo()))
			}
		}
		fmt.Fprintf(x.stdout, "Pre-approval: ports %s, audience %s, until %s\n", strings.Join(ranges, ","),
			audienceText(al.GetOwn(), al.GetGroups()), time.UnixMilli(al.GetUntilMs()).Format(time.RFC3339))
	}
}

func servicesStopMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		if fs.NArg() != 1 {
			fmt.Fprintln(x.stderr, "usage: magrathea services stop [-socket <agent socket>] <service>")
			return 2
		}
		ctx, cancel := deadline(2 * time.Minute)
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "stop")
		if !ok {
			return 1
		}
		if _, err := s.Local().StopService(ctx, connect.NewRequest(&localv1.StopServiceRequest{
			Name: fs.Arg(0)})); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services stop:", err)
			return exitCode(err)
		}
		fmt.Fprintf(x.stdout, "The service %s is stopped. magrathea services start %s starts it again.\n", fs.Arg(0),
			fs.Arg(0))
		return 0
	}
}

func servicesStartMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	life := fs.String("for", "", "the `time` until the end, for example 8h or 7d (default: the time of the last publish)")
	return func() int {
		usage := func(err error) int {
			if err != nil {
				fmt.Fprintln(x.stderr, "magrathea services start:", err)
			}
			fmt.Fprintln(x.stderr, "usage: magrathea services start [-socket <agent socket>] [-for <time>] <service>")
			return 2
		}
		if fs.NArg() != 1 {
			return usage(nil)
		}
		lifetime, err := devservice.ParseLifetime(*life)
		if err != nil {
			return usage(err)
		}
		ctx, cancel := deadline(2 * time.Minute) // a password dialog of polkit
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "start")
		if !ok {
			return 1
		}
		resp, err := s.Local().StartService(ctx, connect.NewRequest(&localv1.StartServiceRequest{Name: fs.Arg(0),
			LifetimeMs: lifetime.Milliseconds()}))
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services start:", err)
			return exitCode(err)
		}
		if resp.Msg.GetState() == "pending" {
			fmt.Fprintf(x.stdout, "The service %s waits for an approver of the network.\n", fs.Arg(0))
		} else {
			fmt.Fprintf(x.stdout, "The service %s is %s%s.\n", fs.Arg(0), resp.Msg.GetState(),
				untilText(resp.Msg.GetEndMs()))
		}
		return 0
	}
}

func servicesAllowMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	portList := fs.String("ports", "", "the TCP `ports` and port ranges, separated by commas (for example 3000-3999,8080)")
	to := fs.String("to", "", "the `audience`, separated by commas: groups of the offer, and own")
	until := fs.String("until", "", "the `end` of the pre-approval: a time from now (8h, 7d), a date or a time in "+
		"RFC 3339; at most 30 days")
	clearIt := fs.Bool("clear", false, "remove the pre-approval")
	return func() int {
		usage := func(err error) int {
			if err != nil {
				fmt.Fprintln(x.stderr, "magrathea services allow:", err)
			}
			fmt.Fprintln(x.stderr, "usage: magrathea services allow [-socket <agent socket>] -ports <from>-<to>,... "+
				"-to <group>|own,... -until <time> | allow -clear")
			return 2
		}
		if fs.NArg() != 0 {
			return usage(nil)
		}
		req, err := devservice.AllowRequest(*clearIt, *portList, *to, *until, time.Now())
		if err != nil {
			return usage(err)
		}
		ctx, cancel := deadline(2 * time.Minute) // a password dialog of polkit
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "allow")
		if !ok {
			return 1
		}
		if _, err := s.Local().SetServiceAllow(ctx, connect.NewRequest(req)); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services allow:", err)
			return exitCode(err)
		}
		if req.GetClear() {
			fmt.Fprintln(x.stdout, "The pre-approval is removed: publish and start ask for the password again.")
		} else {
			fmt.Fprintf(x.stdout, "Until %s, publish and start inside the pre-approval do not ask for the password.\n",
				time.UnixMilli(req.GetAllow().GetUntilMs()).Format(time.RFC3339))
		}
		return 0
	}
}
