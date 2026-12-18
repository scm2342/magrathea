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

	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/wgbridge"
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
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea wgbridge supervise [-dir <dir>]")
			return 2
		}
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea wgbridge supervise:", err)
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		status, _, _ := strings.Cut(os.Getenv("RUNTIME_DIRECTORY"), ":")
		err = wgbridge.Supervise(ctx, wgbridge.SuperviseOptions{ConfigDir: filepath.Join(*dir, "current", "wireguard"),
			KeysDir: filepath.Join(*dir, "keys", "wireguard"), StatusDir: status, Exe: exe,
			Log: nebularun.NewLogger(x.stdout)})
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea wgbridge supervise:", err)
			return 1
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
		err := wgbridge.Run(ctx, wgbridge.Options{Bridge: *bridge, Nebula: *neb, WireGuardKey: *key, Status: *status,
			Build: nebulaVersion, Log: nebularun.NewLogger(x.stdout)})
		switch {
		case errors.Is(err, wgbridge.ErrRestart):
			fmt.Fprintln(x.stderr, "magrathea wgbridge run:", err)
			return wgbridge.ExitRestart
		case err != nil:
			fmt.Fprintln(x.stderr, "magrathea wgbridge run:", err)
			return 1
		}
		return 0
	}
}
