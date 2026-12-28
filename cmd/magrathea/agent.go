package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"os/user"
	"strconv"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/labels"
	"github.com/scm2342/magrathea/internal/oidcflow"
	"github.com/scm2342/magrathea/internal/onboard"
	"github.com/scm2342/magrathea/internal/svcstop"
	"github.com/scm2342/magrathea/internal/syscmd"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/scm2342/magrathea/internal/textsafe"
	"golang.org/x/term"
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

// agentFlags are the flags of join and agent: the NixOS module gives both the same flags (magrathea-join).
func agentFlags(fs *flag.FlagSet) (dir, socket, group, tun *string, dns *bool) {
	dir = fs.String("dir", defaultAgentDir, agentDirHelp)
	socket = fs.String("nebula-socket", defaultNebulaSocket, "control socket `file` of magrathea-nebula")
	group = fs.String("nebula-socket-group", "", "group of the control socket")
	tun = fs.String("tun-dev", defaultTunDev, "TUN device of Nebula (empty: the system decides; macOS)")
	dns = fs.Bool("dns", true, "the overlay DNS: a stub resolver on the overlay addresses, port 53 (needs CAP_NET_BIND_SERVICE)")
	return
}

// joinMain enrolls this device: magrathea join [-name <device>] [-yes] <file | MGJ1:… | https://…/j#v1.…>.
func joinMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdin := x.stdin
	stdout := x.stdout
	stderr := x.stderr
	dir, socket, group, tun, dns := agentFlags(fs)
	name := fs.String("name", "", "name of this device (DNS label; default: the host name)")
	yes := fs.Bool("yes", false, "confirm the network without a question (only for automation)")
	fingerprint := fs.String("fingerprint", "", "join only the network with this `fingerprint` (hex), without a question (a declarative join)")
	joinFD := fs.Int("join-fd", 0, "read the join text from this open file `descriptor` (the wrapper magrathea-join opens the file as the caller)")
	idp := fs.String("idp", "", "a descriptor without a token: log in at this IdP (default: the IdP of the descriptor)")
	device := fs.Bool("device", false, "without a token: the device grant (type a code in a browser on another device)")
	noBrowser := fs.Bool("no-browser", false, "without a token: only print the link of the IdP; do not open the browser (through the agent: the login through the "+
		"edge, else the device grant)")
	web := fs.Bool("web", false, "without a token: a link for a browser on any device, through the edge")
	request := fs.Bool("request", false, "without a token: an access request; your admin decides")
	claimName := fs.String("claim-name", "", "-request: your name for your admin (not verified)")
	claimEmail := fs.String("claim-email", "", "-request: your e-mail address for your admin (not verified)")
	acceptDocs := fs.Bool("accept-documents", false, "-request: accept the required documents of the network that the "+
		"command shows (else it asks on a terminal; through the agent, accept them after the join)")
	agentSocket := fs.String("agent-socket", "", "join through this agent `socket` when the agent runs in the mode "+
		"\"not joined\" (the agent makes the keys, encrypted with its credentials; magrathea-join uses it)")
	agentOnly := fs.Bool("agent-only", false, "with -agent-socket: join only through the agent; fail when no agent "+
		"answers in the mode \"not joined\" (the magrathea-join of the OpenRC service runs as root)")
	// CLI-03 (plan 67 B20): the flags of the wrappers and the services are not in the help of a person.
	hiddenFlags[fs] = map[string]bool{"join-fd": true, "agent-socket": true, "agent-only": true, "nebula-socket": true,
		"nebula-socket-group": true}
	return func() int {
		if joinAgentDefault {
			dirSet := false
			fs.Visit(func(f *flag.Flag) { dirSet = dirSet || f.Name == "dir" })
			*agentSocket, *agentOnly = joinThroughAgent(defaultSocket, *agentSocket, *agentOnly, dirSet)
		}
		if *agentOnly && *agentSocket == "" {
			fmt.Fprintln(stderr, "magrathea join: -agent-only needs -agent-socket")
			return 2
		}
		if fs.NArg() > 1 || (*joinFD > 2 && fs.NArg() == 1) || (*request && (*idp != "" || *device || *web)) {
			fmt.Fprint(stderr, joinUsageLine+"(no argument: read the join text from stdin)\n")
			return 2
		}
		if *fingerprint != "" {
			if b, err := hex.DecodeString(normalHex(*fingerprint)); err != nil || len(b) == 0 { // S-298: not empty
				fmt.Fprintf(stderr, "magrathea join: -fingerprint %q is not hex\n", *fingerprint)
				return 2
			}
		}
		if *yes && *fingerprint == "" {
			fmt.Fprintln(stderr, "magrathea join: warning: -yes accepts each network without a check; "+
				"use -fingerprint <hex> (magrathea admin node list shows it)")
		}
		in := bufio.NewReader(stdin)
		// S-64 (SR-2026-12-02b): the join of the agent in the mode "not joined": the agent makes the keys with its
		// credentials, so that no plain key file is written. Without such an agent, the join below runs as before.
		// The join file of the descriptor is read once: the socket and the join below use the same text.
		fdText := ""
		if *joinFD > 2 {
			b, err := io.ReadAll(io.LimitReader(os.NewFile(uintptr(*joinFD), "join file"), 64<<10))
			if err != nil {
				fmt.Fprintf(stderr, "magrathea join: the join file (descriptor %d): %v\n", *joinFD, err)
				return exitCode(err)
			}
			fdText = strings.TrimSpace(string(b))
		}
		if *agentSocket != "" {
			input := strings.TrimSpace(fs.Arg(0))
			if *joinFD > 2 {
				input = fdText
			} else if input != "" && !strings.HasPrefix(input, "MGJ1:") && !strings.HasPrefix(input, "https://") &&
				!agent.IsDomain(input) {
				b, err := agent.ReadJoinFile(input)
				if err != nil {
					fmt.Fprintf(stderr, "magrathea join: %v\n", err)
					return exitCode(err)
				}
				input = strings.TrimSpace(string(b))
			}
			f, isFile := stdin.(*os.File)
			interactive := isFile && term.IsTerminal(int(f.Fd()))
			o := socketJoinOptions{Input: input, Name: *name, Fingerprint: *fingerprint, Yes: *yes, Interactive: interactive,
				Browser: !*noBrowser && (hasDesktop || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")}
			o.Idp, o.Web, o.Device, o.AcceptDocuments = *idp, *web, *device, *acceptDocs
			// Release 0.44: the method of the flags goes to the guided onboarding of the agent (macOS: the join
			// through an IdP or an access request; the agent makes the keys).
			switch {
			case *request:
				o.Method = string(onboard.MethodRequest)
				o.ClaimName, o.ClaimEmail = claimName, claimEmail
			case *idp != "" || *device || *web:
				o.Method = string(onboard.MethodOidc)
			}
			if code, ok := socketJoin(context.Background(), *agentSocket, in, stdout, stderr, o); ok {
				return code
			}
			if *agentOnly {
				fmt.Fprintf(stderr, "magrathea join: no agent answers in the mode \"not joined\" on %s: start the service "+
					"(%s), or the device joined already (magrathea status)\n", *agentSocket, startService)
				return 1
			}
		}
		text := fs.Arg(0)
		// Plan 40 (ADR-0065): without an argument on a terminal, and without a flag of a method, the guided
		// onboarding; a script gives the text on stdin, or the flags.
		if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) && fs.NArg() == 0 && *joinFD <= 2 && !*yes &&
			*idp == "" && !*device && !*web && !*request {
			return guidedJoin(in, stdout, stderr, *dir, *socket, *group, *tun, *dns, *name, *fingerprint, *noBrowser)
		}
		if *joinFD <= 2 && fs.NArg() == 0 {
			// S-19 (release 0.26): the join text from stdin, not as an argument that other users of the host see in
			// the list of the processes. The first line; the confirmation reads the next line.
			if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
				fmt.Fprint(stderr, "Join text (MGJ1 text, join link, join file or domain): ")
			}
			line, err := readJoinLine(in)
			if err != nil {
				fmt.Fprintf(stderr, "magrathea join: the join text from stdin: %v\n", err)
				return exitCode(err)
			}
			text = line
		}
		if *joinFD > 2 {
			// The wrapper magrathea-join (a bug of release 0.16): it runs the join as the user magrathea, which can
			// not read a file in the home directory of the admin; the wrapper opens the file and gives the descriptor.
			text = fdText
		}
		if _, ferr := os.Stat(text); (*joinFD > 2 || ferr != nil) && agent.IsDomain(text) {
			// The discovery by domain (release 0.22, plan 32 §5.1): example.org or example.org/<network>.
			en, err := agent.Discover(context.Background(), nil, text)
			if err != nil {
				fmt.Fprintf(stderr, "magrathea join: %v\n", err)
				return exitCode(err)
			}
			fmt.Fprint(stdout, discoveryLine(en, text))
			text = en.Descriptor
		} else if *joinFD <= 2 && !strings.HasPrefix(text, "MGJ1:") && !strings.HasPrefix(text, "https://") {
			b, err := os.ReadFile(text)
			if errors.Is(err, os.ErrPermission) {
				fmt.Fprintf(stderr, "magrathea join: %v (the join runs as the user %s: it can not read this file; use "+
					"magrathea-join from release 0.16.1, put the file into /run, or give the MGJ1 text)\n", err, osUserName())
				return 1
			}
			if err != nil {
				fmt.Fprintf(stderr, "magrathea join: %v\n", err)
				return exitCode(err)
			}
			text = string(b)
		}
		if *name == "" {
			h, _ := os.Hostname()
			*name = strings.ToLower(strings.Split(h, ".")[0])
		}
		a := agent.New(agent.Options{Dir: *dir, NebulaSocket: *socket, NebulaRunDir: nebulaRunDir(*socket), NebulaGroup: *group, TunDev: *tun, NoDNS: !*dns,
			Log: slog.New(slog.NewTextHandler(stderr, nil))})
		confirm := func(c agent.Confirmation) bool {
			// S-54: the names come from the network; no control characters in the terminal.
			fmt.Fprintf(stdout, "Network:      %s\nFingerprint:  %s\n", textsafe.Clean(c.NetworkName), // plan 67 B10: as the
				onboard.Fingerprint(c.Fingerprint)) // guided join, in groups of 4 for the comparison
			if c.Idp != "" {
				fmt.Fprintf(stdout, "Login:        at the IdP %s (the enrollment with your account)\n", textsafe.Clean(c.Idp))
			}
			if c.Request {
				fmt.Fprintln(stdout, "Access:       a request; your admin decides")
			}
			if c.RootKey != nil {
				fmt.Fprintf(stdout, "Offline root: %x (the root confirmed the node)\n", c.RootKey)
			} else {
				fmt.Fprintln(stdout, "Offline root: none (compare the fingerprint with your admin)")
			}
			if *fingerprint != "" {
				if !fingerprintMatches(*fingerprint, c.Fingerprint) {
					fmt.Fprintf(stderr, "magrathea join: the network has another fingerprint than -fingerprint %s\n", *fingerprint)
					return false
				}
				return true
			}
			if *yes {
				return true
			}
			fmt.Fprint(stderr, "Join this network? [y/N] ")
			line, _ := askString(in)
			if !isYes(line) {
				fmt.Fprintln(stderr, "Not confirmed (-yes or -fingerprint <hex> joins without a question).")
				return false
			}
			return true
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		oj := &agent.OidcJoin{Idp: *idp, Flow: oidcflow.Options{Device: *device, Web: *web,
			Open: func(u string) error {
				showLoginLink(stdout, "Log in at the IdP in the browser:", u)
				if !*noBrowser && !*web {
					if err := openBrowser(u); err != nil {
						fmt.Fprintf(stderr, "magrathea join: open the link in a browser on this computer (%v)\n", err)
					}
				}
				return nil
			},
			Show: func(code, uri, complete string) { showDeviceCode(stdout, code, uri, complete) }}}
		if *request {
			oj.Request = &agent.AccessJoin{ClaimedName: *claimName, ClaimedEmail: *claimEmail,
				Show: func(code, id string, expires time.Time) {
					fmt.Fprintf(stdout, "Access request %s sent. Verification code: %s\n", id, code)
					fmt.Fprintf(stdout, "Tell your admin the code through another channel (for example, by phone). "+
						"The request ends at %s. Waiting...\n", localTime(expires))
				},
				// Release 0.40 (plan 47 §5.4): the required documents of the network, before the request.
				Documents: func(docs []*apiv1.Document) bool {
					fmt.Fprintln(stdout, "The network asks you to accept these documents:")
					for _, d := range docs {
						fmt.Fprintf(stdout, "\n%s (version %d, hash %x)\n\n", textsafe.Clean(d.GetTitle()), d.GetVersion(), d.GetHash()[:8])
						for _, l := range strings.Split(d.GetText(), "\n") {
							fmt.Fprintln(stdout, textsafe.Clean(l))
						}
					}
					if *acceptDocs {
						fmt.Fprintln(stdout, "\nAccepted (-accept-documents).")
						return true
					}
					f, ok := stdin.(*os.File)
					if !ok || !term.IsTerminal(int(f.Fd())) {
						fmt.Fprintln(stdout, "\nNot accepted: accept them after the approval (magrathea consent list).")
						return false
					}
					fmt.Fprint(stderr, "\nAccept these documents? Type yes: ")
					line, _ := askLine(stdin)
					return strings.TrimSpace(line) == "yes"
				}}
		}
		resp, err := a.JoinWith(ctx, text, *name, runtime.GOOS, confirm, oj)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea join: %v\n", err)
			return exitCode(err)
		}
		state := labels.State(resp.GetState())
		fmt.Fprintf(stdout, "Joined as %s (%s). State: %s. Verification code: %s\n", *name, resp.GetDeviceId(), state,
			resp.GetVerificationCode())
		fmt.Fprintln(stdout, onboard.ResultText(onboard.Result{Name: *name, State: state, // plan 67 B10 (DOCS-FLOWS-11)
			VerificationCode: resp.GetVerificationCode()}))
		return 0
	}
}

// maxJoinText is the largest join text (the same limit as a join file).
const maxJoinText = 64 << 10

// readJoinLine reads one line of at most maxJoinText bytes, without the line end and the spaces around it.
func readJoinLine(in io.ByteReader) (string, error) {
	var b []byte
	for {
		c, err := in.ReadByte()
		if err == io.EOF || c == '\n' && err == nil {
			break
		}
		if err != nil {
			return "", err
		}
		if len(b) == maxJoinText {
			return "", fmt.Errorf("longer than %d bytes", maxJoinText)
		}
		b = append(b, c)
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return "", errors.New("empty (give the join file, the MGJ1 text, the join link or the domain)")
	}
	return text, nil
}

// normalHex is a fingerprint without colons and spaces, in lower case.
func normalHex(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

// fingerprintMatches reports whether the hex fingerprint want is fp (plan 31, question 171).
func fingerprintMatches(want string, fp []byte) bool {
	b, err := hex.DecodeString(normalHex(want))
	return err == nil && len(b) > 0 && bytes.Equal(b, fp)
}

// agentMain runs the control loop: magrathea agent [-dir …].
func agentMain(fs *flag.FlagSet, x cmdIO) func() int {
	stderr := x.stderr
	dir, socket, group, tun, dns := agentFlags(fs)
	agentSocket := fs.String("socket", defaultSocket, agentSocketHelp)
	socketGroup := fs.String("socket-group", "", "group of the users that can use the agent socket")
	settingsGroup := fs.String("settings-group", "", "group of the users that can change the settings of this host through the socket (root and the user of the agent can always)")
	nebulaUnit := fs.String("nebula-unit", "", "the systemd unit of Nebula: the user can disconnect and connect the device "+
		"(the agent stops and starts the unit)")
	joinFile := fs.String("join-file", "", "the join `file` of the declarative join: \"Forget network\" names it for root to delete")
	nebulaPid := fs.String("nebula-pid", "", "the pid `file` of the Nebula of magrathea up: the user can disconnect and connect the "+
		"device (set by magrathea up)")
	nebulaSupervised := fs.Bool("nebula-supervised", false, "root supervises Nebula (magrathea service): the "+
		"user can disconnect and connect the device; the agent writes the file disconnected and waits")
	usePolkit := fs.Bool("polkit", false, "polkit decides the socket calls of other users (the socket gets the mode 0666); "+
		"without polkit or its policy file, only root and the groups")
	identityDir := fs.String("identity-dir", "", "the `folder` for the manifest chain that a backend with the signed "+
		"identity of the caller needs; each user can read it (empty: none)")
	logFlags := addLogFlags(fs)
	metrics := fs.String("metrics-listen", "127.0.0.1:9465", "address of /metrics, /healthz and /readyz (empty: none)")
	deadMan := durationFlag(fs, "dead-man", agent.DefaultDeadMan, "time in which a new configuration must reach a node through the overlay")
	listenPort := fs.Int("listen-port", 0, "a fixed UDP port of Nebula on this device; it wins over the client setting listen.port (0: the setting decides)")
	makeKeys := fs.Bool("make-wrapping-keys", false, "make the credentials of the wrapping keys of the device keys and of the "+
		"keys of its services (dir/agent-key.cred, dir/nebula-key.cred, dir/services-key.cred, with systemd-creds; root; "+
		"each one once) and stop")
	return func() int {
		if *makeKeys {
			if err := makeAgentKeys(*dir); err != nil {
				fmt.Fprintf(stderr, "magrathea agent: %v\n", err)
				return exitCode(err)
			}
			return 0
		}
		log, err := logFlags.logger(stderr)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea agent: %v\n", err)
			return 2
		}
		agent.Version = Version + versionSuffix
		reg := telemetry.NewRegistry()
		opts := agent.Options{Dir: *dir, NebulaSocket: *socket, NebulaRunDir: nebulaRunDir(*socket), NebulaGroup: *group, TunDev: *tun, Log: log,
			SocketPath: *agentSocket, SocketGroup: *socketGroup, SettingsGroup: *settingsGroup, Polkit: *usePolkit,
			Registry: reg, DeadMan: *deadMan, NoDNS: !*dns,
			ListenPort: *listenPort, JoinFile: *joinFile, IdentityDir: *identityDir}
		switch {
		case (*nebulaUnit != "") && *nebulaPid != "", (*nebulaUnit != "" || *nebulaPid != "") && *nebulaSupervised:
			fmt.Fprintln(stderr, "magrathea agent: -nebula-unit, -nebula-pid and -nebula-supervised exclude each other")
			return 2
		case *nebulaSupervised:
			// The supervisor stops Nebula while the file disconnected exists: the switcher only waits.
			opts.Switcher = agent.ProcessSwitcher{NebulaSocket: *socket}
		case *nebulaUnit != "":
			opts.Switcher = agent.SystemdSwitcher{Unit: *nebulaUnit}
		case *nebulaPid != "":
			opts.Switcher = agent.ProcessSwitcher{PidFile: *nebulaPid, NebulaSocket: *socket}
		}
		a := agent.New(opts)
		// OpenBSD: unveil and pledge before the agent runs (plan 57 step g); proc for the switch of magrathea up.
		if err := agent.Sandbox(opts, *nebulaPid != ""); err != nil {
			fmt.Fprintf(stderr, "magrathea agent: %v\n", err)
			return exitCode(err)
		}
		ctx, stop := svcstop.NotifyContext(context.Background()) // SIGTERM, or the stop of the SCM (Windows)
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
}

// makeAgentKeys makes the two credentials of the wrapping keys of the device (ADR-0062) when they do not exist, and the
// file key-protection with their seal (tpm: the host has a TPM2; else host).
func makeAgentKeys(dir string) error {
	// The data directory of the agent (0750, the user magrathea) when it does not exist yet. The user magrathea owns it:
	// root writes each file as a new file (writeNoFollow, S-55).
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		if u, err := user.Lookup("magrathea"); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			if err := os.Chown(dir, uid, gid); err != nil {
				return err
			}
		}
	}
	// The seal is explicit, so that the file key-protection says what systemd-creds used: the TPM2 when its driver and
	// the subsystem of the kernel are there (a VM without the firmware part is "partial", and can still seal).
	seal, withKey := "host", "host"
	if hostTPM() {
		seal, withKey = "tpm", "host+tpm2"
	}
	// makeCredential skips a credential that exists: a device of an earlier release gets only services-key (plan 61).
	for _, n := range []string{agent.CredAgentKey, agent.CredNebulaKey, devservice.CredServicesKey} {
		if err := makeCredential(dir, n, n+".cred", withKey); err != nil {
			return err
		}
	}
	return writeNoFollow(dir, agent.ProtectionFile, []byte(seal+"\n"), 0o644)
}

// hostTPM reports whether systemd-creds can seal with the TPM2 of the host: its driver and the subsystem of the kernel
// are there (a VM without the firmware part is "partial", and can still seal).
func hostTPM() bool {
	cmd, err := syscmd.Command(context.Background(), "systemd-creds", "has-tpm2")
	if err != nil {
		return false
	}
	out, _ := cmd.Output()
	return strings.Contains(string(out), "+driver") && strings.Contains(string(out), "+subsystem")
}

// discoveryLine is the line about a discovered network. The discovery document is not signed: its fields are cleaned
// so that a host of the document can not write control characters or new lines to the terminal (S-317).
func discoveryLine(en *agent.DiscoveryEntry, domain string) string {
	methods := make([]string, 0, len(en.Methods))
	for _, m := range en.Methods {
		methods = append(methods, textsafe.Clean(m))
	}
	return fmt.Sprintf("Network %s (%s) of %s: methods %s\n", textsafe.Clean(en.Network), textsafe.Clean(en.Display),
		textsafe.Clean(domain), strings.Join(methods, ", "))
}
