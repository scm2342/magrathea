//go:build !magrathea_agent

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/internal/k8sproxy"
)

// k8sCommand is `magrathea k8s` (release 0.47, plan 56): the processes in a Kubernetes cluster.
func k8sCommand() *command {
	return group("k8s", &command{name: "proxy", setup: k8sProxyMain, values: logValues})
}

// k8sProxyMain is `magrathea k8s proxy -config <file>`: the device of one Kubernetes Service (plan 56 §9).
func k8sProxyMain(fs *flag.FlagSet, x cmdIO) func() int {
	config := fs.String("config", "/etc/magrathea/proxy.yaml", "the configuration `file` of the proxy (from the operator)")
	lf := addLogFlags(fs)
	return func() int {
		if fs.NArg() != 0 {
			fs.Usage()
			return 2
		}
		log, err := lf.logger(x.stderr)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea k8s proxy: %v\n", err)
			return 2
		}
		cfg, err := k8sproxy.LoadConfig(*config)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea k8s proxy: %v\n", err)
			return 1
		}
		var store k8sproxy.KeyStore
		if cfg.Keys == "secret" {
			api, err := k8sapi.InCluster()
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea k8s proxy: keys secret: %v\n", err)
				return 1
			}
			store = &k8sproxy.SecretStore{API: api, Namespace: api.Namespace, Name: cfg.Secret}
		}
		p, err := k8sproxy.New(cfg, store, Version, log.With("component", "k8s-proxy"))
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea k8s proxy: %v\n", err)
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := p.Run(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(x.stderr, "magrathea k8s proxy: %v\n", err)
			return 1
		}
		return 0
	}
}
