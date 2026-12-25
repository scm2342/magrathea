package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/hooks"
)

// hooksMain is magrathea hooks (release 0.41, plan 54 §6): the service that runs the local hooks of the host admin at
// the events of the agent. It runs as root (the unit magrathea-hooks.service, off by default).
func hooksMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", defaultSocket, "the agent socket `file`")
	dir := fs.String("dir", hooks.DefaultDir, "the hook `directory`: only files of root that the group and the others "+
		"can not write, with a name of letters, digits, - and _")
	agentDir := fs.String("agent-dir", defaultAgentDir, "the state `directory` of the agent (its routing.json)")
	timeout := durationFlag(fs, "timeout", hooks.DefaultTimeout, "the longest run of one hook")
	print := fs.Bool("print", false, "write the event of the current state (the JSON on stdin of a hook) and stop")
	run := fs.String("run", "", "run the hooks once for this `event` with the current state, and stop (to test the hooks)")
	logs := addLogFlags(fs)
	return func() int {
		log, err := logs.logger(x.stderr)
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea hooks:", err)
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		dial := func(ctx context.Context) (hooks.Watcher, error) {
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return devclient.DialSocket(dctx, *socket)
		}
		s := &hooks.Service{Dial: dial, RoutingPath: filepath.Join(*agentDir, "current", gateway.FileName),
			Runner: &hooks.Runner{Dir: *dir, Timeout: *timeout, Log: log}, Log: log}
		if *print || *run != "" {
			w, err := dial(ctx)
			if err != nil {
				fmt.Fprintln(x.stderr, "magrathea hooks:", err)
				return exitCode(err)
			}
			ev, err := s.Current(ctx, w)
			if err != nil {
				fmt.Fprintln(x.stderr, "magrathea hooks:", err)
				return exitCode(err)
			}
			if *print {
				ev.Event = hooks.EventStart
				enc := json.NewEncoder(x.stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(ev)
				return 0
			}
			ev.Event = *run
			s.Runner.Run(ctx, ev)
			return 0
		}
		log.Info("hooks: started", "dir", *dir, "socket", *socket)
		s.Run(ctx)
		return 0
	}
}
