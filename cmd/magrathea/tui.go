package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/tui"
	"golang.org/x/term"
)

// tuiBackend is the client library for the TUI: a login replaces the old session.
type tuiBackend struct{ *admin.Client }

func (b tuiBackend) Login(ctx context.Context, login, password, code, recovery string) error {
	b.Session = nil
	return b.Client.Login(ctx, login, password, code, recovery)
}

func (b tuiBackend) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, tui.Pending, error) {
	p, err := b.Client.Prepare(ctx, ops...)
	if err != nil {
		return nil, nil, err
	}
	return p.Effects, p, nil
}

func (b tuiBackend) PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error) {
	nd, err := b.Client.PrepareAddDevice(ctx, valid)
	if err != nil {
		return nil, "", nil, err
	}
	return nd.Effects, nd.Mode, nd.Create, nil
}

// tuiMain runs `magrathea tui` (plans/20).
func tuiMain(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea tui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", clientDefaultDir(), "state directory of the agent of this device")
	socket := fs.String("socket", "", "agent socket (default "+defaultSocket+"; the key in -dir if this user can read it)")
	interval := fs.Duration("interval", 5*time.Second, "time between two refreshes")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		fmt.Fprintln(stderr, "magrathea tui: needs a terminal; use the CLI in scripts (magrathea admin -h)")
		return 1
	}
	c, err := openClient(*dir, *socket)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea tui: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	err = tui.Run(ctx, tuiBackend{c}, tui.Options{Interval: *interval, OnLogin: func() error { return saveSession(c) }})
	if err != nil {
		fmt.Fprintf(stderr, "magrathea tui: %v\n", err)
		return 1
	}
	return 0
}
