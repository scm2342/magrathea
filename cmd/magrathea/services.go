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
	c := group("services", leaf("list", servicesListMain), leaf("publish", servicesPublishMain),
		leaf("stop", servicesStopMain), leaf("start", servicesStartMain), leaf("remove", servicesRemoveMain),
		leaf("backend", servicesBackendMain), leaf("allow", servicesAllowMain),
		leaf("supervise", servicesSuperviseMain), leaf("run", servicesRunMain))
	c.usage = "usage: magrathea services list | publish -name <service> -port <ports> -to <audience> [-for <time>] " +
		"[-zone <names>] | stop <service> | start [-for <time>] <service> | remove <service> | " +
		"backend <service> <port>=<backend> | allow -ports <ranges> -to <audience> -until <time> | allow -clear | " +
		"supervise | run\n" +
		"  list       the services of this device, their ports with the local backends, and their state; the " +
		"pre-approval\n" +
		"  publish    publish or change a service of this device inside the offer\n" +
		"  stop       stop a service of this device (its name and its address stay reserved)\n" +
		"  start      start a stopped service again, with a new end\n" +
		"  remove     remove a service of this device\n" +
		"  backend    set the local backend of a port of a service (127.0.0.0/8 or ::1 with a port); " +
		"<port>= sets the default\n" +
		"  allow      the pre-approval: inside it, publish and start do not ask for the password\n" +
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

// parseServicePorts reads the ports of -port: "443,8443=127.0.0.1:9443" (a port with an optional local backend).
func parseServicePorts(v string) ([]uint32, map[uint32]string, error) {
	var ports []uint32
	backends := map[uint32]string{}
	for _, item := range splitList(v) {
		port, backend, withBackend := strings.Cut(item, "=")
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return nil, nil, fmt.Errorf("the port %q is not a TCP port", port)
		}
		ports = append(ports, uint32(p))
		if withBackend {
			backends[uint32(p)] = backend
		}
	}
	if len(ports) == 0 {
		return nil, nil, errors.New("-port is necessary")
	}
	return ports, backends, nil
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
		ports, backends, err := parseServicePorts(*portList)
		if err != nil {
			return usage(err)
		}
		groups, own := parseAudience(*to)
		if len(groups) == 0 && !own {
			return usage(errors.New("-to is necessary"))
		}
		lifetime, err := parseLifetime(*life)
		if err != nil {
			return usage(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // a password dialog of polkit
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
			return 1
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
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "remove")
		if !ok {
			return 1
		}
		if _, err := s.Local().RemoveService(ctx, connect.NewRequest(&localv1.RemoveServiceRequest{
			Name: fs.Arg(0)})); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services remove:", err)
			return 1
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

// parseAudience reads -to: groups of the offer, and the keyword own (the other devices of the same user).
func parseAudience(v string) (groups []string, own bool) {
	for _, g := range splitList(v) {
		if g == "own" {
			own = true
		} else {
			groups = append(groups, g)
		}
	}
	return groups, own
}

// parseLifetime reads a time like 30m, 8h or 7d (d: 24 h); empty is 0.
func parseLifetime(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	if n, ok := strings.CutSuffix(v, "d"); ok {
		d, err := strconv.ParseUint(n, 10, 16)
		if err != nil || d == 0 {
			return 0, fmt.Errorf("the time %q (for example 30m, 8h or 7d)", v)
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("the time %q (for example 30m, 8h or 7d)", v)
	}
	return d, nil
}

// parseUntil reads -until: a time from now (8h, 7d), a date (2006-01-02, the start of the day in the local time zone)
// or a time in RFC 3339.
func parseUntil(v string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation(time.DateOnly, v, time.Local); err == nil {
		return t, nil
	}
	d, err := parseLifetime(v)
	if err != nil || d == 0 {
		return time.Time{}, fmt.Errorf("-until %q: a time (8h, 7d), a date (2026-12-31) or a time in RFC 3339", v)
	}
	return now.Add(d), nil
}

// parsePortRanges reads -ports of allow: "3000-3999,8080".
func parsePortRanges(v string) ([]*localv1.PortRange, error) {
	var out []*localv1.PortRange
	for _, item := range splitList(v) {
		from, to, isRange := strings.Cut(item, "-")
		if !isRange {
			to = from
		}
		f, err1 := strconv.ParseUint(from, 10, 16)
		t, err2 := strconv.ParseUint(to, 10, 16)
		if err1 != nil || err2 != nil || f == 0 || f > t {
			return nil, fmt.Errorf("the port range %q", item)
		}
		out = append(out, &localv1.PortRange{From: uint32(f), To: uint32(t)})
	}
	if len(out) == 0 {
		return nil, errors.New("-ports is necessary")
	}
	return out, nil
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
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "stop")
		if !ok {
			return 1
		}
		if _, err := s.Local().StopService(ctx, connect.NewRequest(&localv1.StopServiceRequest{
			Name: fs.Arg(0)})); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services stop:", err)
			return 1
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
		lifetime, err := parseLifetime(*life)
		if err != nil {
			return usage(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // a password dialog of polkit
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "start")
		if !ok {
			return 1
		}
		resp, err := s.Local().StartService(ctx, connect.NewRequest(&localv1.StartServiceRequest{Name: fs.Arg(0),
			LifetimeMs: lifetime.Milliseconds()}))
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea services start:", err)
			return 1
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
		req, err := allowRequest(*clearIt, *portList, *to, *until, time.Now())
		if err != nil {
			return usage(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // a password dialog of polkit
		defer cancel()
		s, ok := servicesSocket(ctx, *socket, x, "allow")
		if !ok {
			return 1
		}
		if _, err := s.Local().SetServiceAllow(ctx, connect.NewRequest(req)); err != nil {
			fmt.Fprintln(x.stderr, "magrathea services allow:", err)
			return 1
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

// allowRequest makes the request of services allow from its flags.
func allowRequest(clearIt bool, portList, to, until string, now time.Time) (*localv1.SetServiceAllowRequest, error) {
	if clearIt {
		if portList != "" || to != "" || until != "" {
			return nil, errors.New("-clear has no other flags")
		}
		return &localv1.SetServiceAllowRequest{Clear: true}, nil
	}
	ranges, err := parsePortRanges(portList)
	if err != nil {
		return nil, err
	}
	groups, own := parseAudience(to)
	if len(groups) == 0 && !own {
		return nil, errors.New("-to is necessary")
	}
	if until == "" {
		return nil, errors.New("-until is necessary")
	}
	end, err := parseUntil(until, now)
	if err != nil {
		return nil, err
	}
	return &localv1.SetServiceAllowRequest{Allow: &localv1.ServiceAllow{Ports: ranges, Own: own, Groups: groups,
		UntilMs: end.UnixMilli()}}, nil
}
