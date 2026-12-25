package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/wgbridge/runner"
)

// wgbridgeCommand is magrathea wgbridge (plan 58 §9): the WireGuard bridges of this host. The unit
// magrathea-wgbridge runs `supervise`; it starts `run` for each bridge.
func wgbridgeCommand() *command {
	c := group("wgbridge", leaf("supervise", wgbridgeSuperviseMain), leaf("run", wgbridgeRunMain))
	c.usage = "usage: magrathea wgbridge supervise [-dir <dir>] | wgbridge run -bridge <file> -nebula <file> -key <file>\n" +
		"  supervise  run the WireGuard bridges of this host: one process for each bridge (the unit magrathea-wgbridge)\n" +
		"  run        run one bridge in its own network namespace (supervise starts it)\n"
	return c
}

func wgbridgeSuperviseMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", "/var/lib/magrathea", "the data `directory` of the agent (or of the server node)")
	nebulaRun := fs.String("nebula-runtime-dir", "/run/magrathea", "the runtime `directory` of magrathea nebula (its "+
		"status file has the firewall mode; a server node: /run/magrathea-server)")
	server := fs.Bool("server", false, "the bridges of a server node: the generation in <dir>/nebula/current, no "+
		"switch of a user")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea wgbridge supervise [-dir <dir>] [-nebula-runtime-dir <dir>] [-server]")
			return 2
		}
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea wgbridge supervise:", err)
			return exitCode(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		status, _, _ := strings.Cut(os.Getenv("RUNTIME_DIRECTORY"), ":")
		data, config := *dir, filepath.Join(*dir, "current")
		if *server {
			data, config = "", filepath.Join(*dir, "nebula", "current")
		}
		err = runner.Supervise(ctx, runner.SuperviseOptions{DataDir: data, ConfigDir: config,
			KeysDir: filepath.Join(*dir, "keys"), StatusDir: status, Exe: exe,
			ModeFile: filepath.Join(*nebulaRun, gateway.StatusFile),
			Log:      nebularun.NewLogger(x.stdout)})
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea wgbridge supervise:", err)
			return exitCode(err)
		}
		return 0
	}
}

func wgbridgeRunMain(fs *flag.FlagSet, x cmdIO) func() int {
	bridge := fs.String("bridge", "", "the bridge `file` (bridge.pb)")
	neb := fs.String("nebula", "", "the Nebula configuration `file` of the bridge identity")
	key := fs.String("key", "", "the WireGuard key `file` of the bridge (.enc: encrypted with the credential nebula-key)")
	status := fs.String("status", "", "the status `file` for the agent")
	return func() int {
		if fs.NArg() != 0 || *bridge == "" || *neb == "" || *key == "" {
			fmt.Fprintln(x.stderr, "usage: magrathea wgbridge run -bridge <file> -nebula <file> -key <file> [-status <file>]")
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		err := runner.Run(ctx, runner.Options{Bridge: *bridge, Nebula: *neb, WireGuardKey: *key, Status: *status,
			Build: nebulaVersion, Log: nebularun.NewLogger(x.stdout)})
		switch {
		case errors.Is(err, runner.ErrRestart):
			fmt.Fprintln(x.stderr, "magrathea wgbridge run:", err)
			return runner.ExitRestart
		case err != nil:
			fmt.Fprintln(x.stderr, "magrathea wgbridge run:", err)
			return exitCode(err)
		}
		return 0
	}
}
