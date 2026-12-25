//go:build !magrathea_agent

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/scm2342/magrathea/internal/edge"
)

// edgeMain is `magrathea edge -config <file>` (release 0.22, plan 32 §4): the optional public component of an
// organization. SIGHUP reads the configuration again (a restart of the listeners).
func edgeMain(fs *flag.FlagSet, x cmdIO) func() int {
	config := fs.String("config", "/etc/magrathea/edge.yaml", "the configuration `file` of the edge")
	lf := addLogFlags(fs)
	return func() int {
		if fs.NArg() != 0 {
			fs.Usage()
			return 2
		}
		log, err := lf.logger(x.stderr)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea edge: %v\n", err)
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		for {
			cfg, err := edge.LoadConfig(*config)
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea edge: %v\n", err)
				return exitCode(err)
			}
			e, err := edge.New(cfg, log.With("component", "edge"))
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea edge: %v\n", err)
				return exitCode(err)
			}
			rctx, cancel := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- e.Run(rctx) }()
			select {
			case err := <-done:
				cancel()
				if err != nil {
					fmt.Fprintf(x.stderr, "magrathea edge: %v\n", err)
					return exitCode(err)
				}
				return 0
			case <-hup:
				log.Info("SIGHUP: the configuration again (the bundles come again from the nodes)")
				cancel()
				<-done
			}
		}
	}
}
