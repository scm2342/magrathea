package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/gui"
)

// guiBackend is the client library for the GUI: a login replaces the old session (as for the TUI).
type guiBackend struct{ *admin.Client }

func (b guiBackend) Login(ctx context.Context, login, password, code, recovery string) error {
	b.Session = nil
	return b.Client.Login(ctx, login, password, code, recovery)
}

func (b guiBackend) PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error) {
	nd, err := b.Client.PrepareAddDevice(ctx, valid)
	if err != nil {
		return nil, "", nil, err
	}
	return nd.Effects, nd.Mode, nd.Create, nil
}

func (b guiBackend) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, gui.Pending, error) {
	p, err := b.Client.Prepare(ctx, ops...)
	if err != nil {
		return nil, nil, err
	}
	return p.Effects, p, nil
}

// guiMain runs `magrathea gui` (plans/29): the local web GUI on the loopback addresses.
func guiMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea gui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", clientDefaultDir(), "state directory of the agent of this device")
	socket := fs.String("socket", "", "agent socket (default "+defaultSocket+"; the key in -dir if this user can read it)")
	noBrowser := fs.Bool("no-browser", false, "only print the link; do not open the browser")
	idle := fs.Duration("idle-stop", 12*time.Hour, "stop after this time without a request (0: never)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	c, err := openClient(*dir, *socket)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea gui: %v\n", err)
		return 1
	}
	stop := *idle
	if stop == 0 {
		stop = -1
	}
	s, err := gui.New(guiBackend{c}, gui.Options{
		OnLogin: func() error { return saveSession(c) }, IdleStop: stop,
		Log: slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if err != nil {
		fmt.Fprintf(stderr, "magrathea gui: %v\n", err)
		return 1
	}
	ls, err := s.Listen()
	if err != nil {
		fmt.Fprintf(stderr, "magrathea gui: %v\n", err)
		return 1
	}
	u := s.URL()
	fmt.Fprintf(stdout, "Magrathea GUI: %s\nThe link is valid once and for 60 seconds. Stop the GUI with ctrl+c.\n", u)
	if !*noBrowser {
		if err := openBrowser(u); err != nil {
			fmt.Fprintf(stderr, "magrathea gui: open the link in your browser (%v)\n", err)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := s.Serve(ctx, ls); err != nil {
		fmt.Fprintf(stderr, "magrathea gui: %v\n", err)
		return 1
	}
	return 0
}

// openBrowser opens the link in the browser of the user. Other local users can read the arguments of the process:
// thus the secret in the link is valid only once and for 60 seconds (ADR-0027).
func openBrowser(u string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	cmd := exec.Command(name, u)
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
