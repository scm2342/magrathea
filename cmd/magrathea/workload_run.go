package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/workloadrun"
)

// workloadCommand is magrathea workload (plan 78, ADR-0106): an instance of a workload class for each executable. In
// both builds (question 668).
func workloadCommand() *command {
	c := group("workload", &command{name: "run", setup: workloadRunMain, values: logValues},
		&command{name: "leave", setup: workloadLeaveMain, values: logValues})
	c.usage = "usage: magrathea workload run [flags] -- <executable> [<argument> …] | workload leave [flags]\n" +
		"  run    run an instance of a workload class: one process of the executable for each connection of the port\n" +
		"  leave  remove the device of the instance of a key directory, and its keys (stop workload run first)\n"
	return c
}

// workloadInstance is the part of an embed.Instance that the command uses (a fake in the tests).
type workloadInstance interface {
	Listen(port uint16) (workloadrun.Listener, error)
	Wait(ctx context.Context) error
	Status() embed.Status
	Stop()
	Leave(ctx context.Context) error
}

// embedInstance is a workloadInstance of internal/embed.
type embedInstance struct{ *embed.Instance }

func (e embedInstance) Listen(port uint16) (workloadrun.Listener, error) {
	l, err := e.Instance.Listen(port)
	if err != nil {
		return nil, err
	}
	return l, nil
}

// The parts of workload run that the tests replace: the start of the instance, the preparation of the process, the
// user ID and the signals of the stop.
var (
	workloadStart = func(cfg embed.Config) (workloadInstance, error) {
		in, err := embed.Start(cfg)
		if err != nil {
			return nil, err
		}
		return embedInstance{in}, nil
	}
	workloadHarden     = workloadrun.Harden
	workloadGetuid     = os.Getuid
	workloadLookupUser = workloadrun.LookupUser
	workloadCanSetID   = workloadrun.CanSetID
	workloadSignals    = func() (<-chan os.Signal, func()) {
		c := make(chan os.Signal, 2)
		signal.Notify(c, syscall.SIGTERM, os.Interrupt)
		return c, func() { signal.Stop(c) }
	}
)

// workloadRunOptions are the flags of workload run.
type workloadRunOptions struct {
	joinFile, tokenFile, stateDir, wrappingKeyFile, k8sTokenFile, class, instance, handlerUser string
	port, maxHandlers, maxPerCaller                                                            int
	timeout                                                                                    time.Duration
}

func workloadRunMain(fs *flag.FlagSet, x cmdIO) func() int {
	var o workloadRunOptions
	fs.StringVar(&o.joinFile, "join-file", "", "the `file` of the join text of the class (MGJ1 or a join link; necessary)")
	fs.StringVar(&o.tokenFile, "token-file", "", "a `file` with a class token, in place of the token of the join text "+
		"(only the first enrollment)")
	fs.StringVar(&o.stateDir, "state-dir", "", "the key `directory` (an absolute path; necessary, except with "+
		"-k8s-token-file)")
	fs.StringVar(&o.wrappingKeyFile, "wrapping-key-file", "", "a `file` with 32 bytes that encrypt the state file")
	fs.StringVar(&o.k8sTokenFile, "k8s-token-file", "", "the `file` of a projected ServiceAccount token (the "+
		"ServiceAccount mode)")
	fs.StringVar(&o.class, "class", "", "the `name` of the class (necessary in the ServiceAccount mode)")
	fs.StringVar(&o.instance, "instance", "", "the instance `name` (a DNS label; default: the name of the token, else "+
		"a name of the server node)")
	fs.IntVar(&o.port, "port", 0, "the TCP `port` of the overlay, 1 to 65535 (necessary)")
	fs.IntVar(&o.maxHandlers, "max-handlers", workloadrun.DefaultMaxHandlers, "the handlers at the same time, 1 to "+
		fmt.Sprint(workloadrun.MaxMaxHandlers))
	fs.IntVar(&o.maxPerCaller, "max-handlers-per-caller", workloadrun.DefaultMaxHandlersPerCaller, "the handlers of "+
		"one caller at the same time, 1 to -max-handlers (default: 8, or -max-handlers when it is smaller)")
	fs.StringVar(&o.handlerUser, "handler-user", "", "the `user` of the handlers (its groups too; needs CAP_SETUID, CAP_SETGID and "+
		"CAP_KILL; default: the user of the command, which can read the key directory)")
	timeout := durationFlag(fs, "timeout", workloadrun.DefaultTimeout, "the longest time of a handler from its start, "+
		"1s to 24h")
	lf := addLogFlags(fs)
	return func() int {
		o.timeout = *timeout
		perCallerSet := false
		fs.Visit(func(f *flag.Flag) { perCallerSet = perCallerSet || f.Name == "max-handlers-per-caller" })
		if !perCallerSet {
			o.maxPerCaller = min(workloadrun.DefaultMaxHandlersPerCaller, o.maxHandlers)
		}
		if fs.NArg() == 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea workload run [flags] -- <executable> [<argument> …]")
			return codeUsage
		}
		log, err := lf.logger(x.stderr)
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea workload run:", err)
			return codeUsage
		}
		if err := runWorkload(o, fs.Args(), log); err != nil {
			fmt.Fprintln(x.stderr, "magrathea workload run:", err)
			return codeError
		}
		return codeOK
	}
}

// runWorkload is workload run after the parse of the flags (plan 78 §4.2): the preparation of the process, the checks,
// the start of the instance and of its listener, the handlers until a signal of the stop.
func runWorkload(o workloadRunOptions, argv []string, log *slog.Logger) error {
	if err := workloadHarden(); err != nil {
		return err
	}
	cfg, hcfg, err := workloadConfig(o, argv, log)
	if err != nil {
		return err
	}
	in, err := workloadStart(cfg)
	if err != nil {
		return err
	}
	l, err := in.Listen(uint16(o.port))
	if err != nil {
		in.Stop()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go workloadReport(ctx, in, log, o.port)
	srv := workloadrun.New(hcfg)
	sig, stopSignals := workloadSignals()
	defer stopSignals()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	var serveErr error
	select {
	case s := <-sig:
		log.Info("the command stops: no new connections; the running handlers get the grace time", "signal",
			s.String(), "grace", workloadStopGrace.String())
	case serveErr = <-served:
		log.Error("the listener ended", "error", serveErr)
	}
	// Plan 78 §4.7: the listener closes (the waiting connections close too), the running handlers get the grace time
	// (a second signal skips it), then SIGTERM and SIGKILL to each group; the instance stops and keeps its keys.
	_ = l.Close()
	skip, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		select {
		case <-sig:
			log.Info("a second signal: the handlers stop now")
			close(skip)
		case <-stopped:
		}
	}()
	srv.Shutdown(workloadStopGrace, skip)
	close(stopped)
	if serveErr == nil {
		if err := <-served; err != nil && !errors.Is(err, net.ErrClosed) {
			serveErr = err
		}
	}
	cancel()
	in.Stop()
	if serveErr != nil && !errors.Is(serveErr, net.ErrClosed) {
		return serveErr
	}
	log.Info("the command stopped")
	return nil
}

// workloadStopGrace is the time of the running handlers at a stop (plan 78 §4.7; the tests change it).
var workloadStopGrace = workloadrun.StopGrace

// workloadConfig checks the flags and the executable (plan 78 §4.2 step 2) and returns the configuration of the
// instance and of the handlers.
func workloadConfig(o workloadRunOptions, argv []string, log *slog.Logger) (embed.Config, workloadrun.Config, error) {
	var cfg embed.Config
	switch {
	case o.port < 1 || o.port > 65535:
		return cfg, workloadrun.Config{}, errors.New("the flag -port is necessary: a TCP port of the overlay, 1 to 65535")
	case o.maxHandlers < 1 || o.maxHandlers > workloadrun.MaxMaxHandlers:
		return cfg, workloadrun.Config{}, fmt.Errorf("-max-handlers must be 1 to %d", workloadrun.MaxMaxHandlers)
	case o.maxPerCaller < 1 || o.maxPerCaller > o.maxHandlers:
		return cfg, workloadrun.Config{}, errors.New("-max-handlers-per-caller must be 1 to -max-handlers")
	case o.timeout < workloadrun.MinTimeout || o.timeout > workloadrun.MaxTimeout:
		return cfg, workloadrun.Config{}, errors.New("-timeout must be 1s to 24h")
	case o.joinFile == "":
		return cfg, workloadrun.Config{}, errors.New("the flag -join-file is necessary")
	case o.stateDir == "" && o.k8sTokenFile == "":
		return cfg, workloadrun.Config{}, errors.New("the flag -state-dir is necessary (the key directory; only the " +
			"ServiceAccount mode with -k8s-token-file can keep the keys in memory)")
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return cfg, workloadrun.Config{}, fmt.Errorf("the executable %s: %w", argv[0], err)
	}
	if path, err = filepath.Abs(path); err != nil {
		return cfg, workloadrun.Config{}, fmt.Errorf("the executable %s: %w", argv[0], err)
	}
	hu, err := workloadHandlerUser(o.handlerUser, log)
	if err != nil {
		return cfg, workloadrun.Config{}, err
	}
	cfg, err = workloadReadFiles(o, log)
	if err != nil {
		return cfg, workloadrun.Config{}, err
	}
	cfg.K8sTokenFile, cfg.Class, cfg.Instance = o.k8sTokenFile, o.class, o.instance
	cfg.MaxConns, cfg.MaxConnsPerCaller = o.maxHandlers+workloadrun.AcceptQueue, o.maxPerCaller
	var secrets []string // plan 78 §4.4: a variable with one of these paths is not for a handler
	for _, p := range []string{o.joinFile, o.tokenFile, o.wrappingKeyFile, o.k8sTokenFile, o.stateDir} {
		if p == "" {
			continue
		}
		secrets = append(secrets, p)
		if abs, err := filepath.Abs(p); err == nil && abs != p {
			secrets = append(secrets, abs)
		}
	}
	return cfg, workloadrun.Config{Path: path, Args: argv[1:], MaxHandlers: o.maxHandlers, Timeout: o.timeout,
		SecretPaths: secrets, User: hu, Log: log}, nil
}

// workloadHandlerUser returns the user of the handlers (plan 78 §4.9, question 667): nil without -handler-user (with
// a warning; the command as root is refused). The command refuses root and its own user as -handler-user, and a
// command without CAP_SETUID and CAP_SETGID.
func workloadHandlerUser(name string, log *slog.Logger) (*workloadrun.User, error) {
	own := workloadGetuid()
	if name == "" {
		if own == 0 {
			return nil, errors.New("the command runs as root: a handler as root is refused (give -handler-user)")
		}
		log.Warn("the handlers run as the user of the command and can read the key directory; use -handler-user")
		return nil, nil
	}
	u, err := workloadLookupUser(name)
	if err != nil {
		return nil, fmt.Errorf("-handler-user: %w", err)
	}
	switch {
	case u.UID == 0:
		return nil, errors.New("-handler-user: a handler as root is refused")
	case int(u.UID) == own:
		return nil, errors.New("-handler-user: the user of the command is refused: the handlers could read the key " +
			"directory")
	case !workloadCanSetID():
		return nil, errors.New("-handler-user: the command can not change the user: it needs CAP_SETUID, CAP_SETGID " +
			"and CAP_KILL (for example AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL in the unit)")
	}
	return &u, nil
}

// workloadReport logs the last error of the start until the instance runs; then it logs the instance name and sends
// READY=1 to systemd (Type=notify).
func workloadReport(ctx context.Context, in workloadInstance, log *slog.Logger, port int) {
	running := make(chan struct{})
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		last := ""
		for {
			select {
			case <-running:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if e := in.Status().LastError; e != "" && e != last {
					log.Warn("the instance does not run yet", "error", e)
					last = e
				}
			}
		}
	}()
	if in.Wait(ctx) != nil {
		return
	}
	close(running)
	log.Info("the instance runs", "name", in.Status().Name, "port", port)
	nebularun.NotifyReady()
}

// workloadReadFiles returns the configuration of the instance with the contents of the files of the flags: the join
// text, the class token and the wrapping key.
func workloadReadFiles(o workloadRunOptions, log *slog.Logger) (embed.Config, error) {
	join, err := os.ReadFile(o.joinFile)
	if err != nil {
		return embed.Config{}, fmt.Errorf("-join-file: %w", err)
	}
	cfg := embed.Config{Join: strings.TrimSpace(string(join)), StateDir: o.stateDir, Version: Version, Log: log}
	if o.tokenFile != "" {
		b, err := os.ReadFile(o.tokenFile)
		if err != nil {
			return embed.Config{}, fmt.Errorf("-token-file: %w", err)
		}
		cfg.Token = strings.TrimSpace(string(b))
	}
	if o.wrappingKeyFile != "" {
		b, err := os.ReadFile(o.wrappingKeyFile)
		if err != nil {
			return embed.Config{}, fmt.Errorf("-wrapping-key-file: %w", err)
		}
		if len(b) != 32 {
			return embed.Config{}, fmt.Errorf("-wrapping-key-file: the file has %d bytes, not 32 bytes", len(b))
		}
		cfg.WrappingKey = b
	}
	return cfg, nil
}

// workloadLeaveMain is magrathea workload leave (plan 78 §4.7, question 668): it starts the instance from its key
// directory, waits until it runs, and removes its device and its keys (embed.Instance.Leave).
func workloadLeaveMain(fs *flag.FlagSet, x cmdIO) func() int {
	var o workloadRunOptions
	fs.StringVar(&o.joinFile, "join-file", "", "the `file` of the join text of the class (necessary)")
	fs.StringVar(&o.stateDir, "state-dir", "", "the key `directory` of the instance (necessary)")
	fs.StringVar(&o.wrappingKeyFile, "wrapping-key-file", "", "the `file` with the 32 bytes that encrypt the state "+
		"file")
	wait := durationFlag(fs, "wait", 30*time.Second, "the longest time until the instance runs and the server nodes "+
		"answer")
	lf := addLogFlags(fs)
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea workload leave -join-file <file> -state-dir <dir> "+
				"[-wrapping-key-file <file>] [-wait <duration>]")
			return codeUsage
		}
		log, err := lf.logger(x.stderr)
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea workload leave:", err)
			return codeUsage
		}
		if err := workloadLeave(o, *wait, log); err != nil {
			fmt.Fprintln(x.stderr, "magrathea workload leave:", err)
			return codeError
		}
		fmt.Fprintln(x.stdout, "The instance left its network: its device and its keys are removed.")
		return codeOK
	}
}

// workloadLeave is workload leave after the parse of the flags.
func workloadLeave(o workloadRunOptions, wait time.Duration, log *slog.Logger) error {
	switch {
	case o.joinFile == "":
		return errors.New("the flag -join-file is necessary")
	case o.stateDir == "":
		return errors.New("the flag -state-dir is necessary (the key directory of the instance)")
	}
	cfg, err := workloadReadFiles(o, log)
	if err != nil {
		return err
	}
	in, err := workloadStart(cfg)
	if err != nil {
		if strings.Contains(err.Error(), "another process uses the key directory") {
			return fmt.Errorf("%w (stop magrathea workload run of this key directory first)", err)
		}
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	if err := in.Wait(ctx); err != nil {
		in.Stop()
		return fmt.Errorf("the instance does not run: %w", err)
	}
	if err := in.Leave(ctx); err != nil {
		in.Stop()
		return err
	}
	return nil
}
