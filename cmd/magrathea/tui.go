//go:build !magrathea_agent

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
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

// LoginConfirmation is the confirmation of this device at the last login (plan 68 §4.6; RenewNow is of admin.Client).
func (b tuiBackend) LoginConfirmation() *apiv1.DeviceConfirmation { return b.Confirmation }

// The TUI uses both through an optional interface: the compiler checks them here.
var _ interface {
	LoginConfirmation() *apiv1.DeviceConfirmation
	RenewNow(context.Context) (bool, error)
} = tuiBackend{}

func (b tuiBackend) Prepare(ctx context.Context, ops ...*raftv1.Operation) (*apiv1.Effects, tui.Pending, error) {
	p, err := b.Client.Prepare(ctx, ops...)
	if err != nil {
		return nil, nil, err
	}
	return p.Effects, p, nil
}

// Invitation is the invitation without a token (plan 40 §3.5): the invitation link of the edge, else the join
// descriptor of the first IdP.
func (b tuiBackend) Invitation(ctx context.Context) (string, error) {
	if edge := edgeURL(ctx, b.Client); edge != "" {
		return strings.TrimRight(edge, "/") + "/j", nil
	}
	idps, err := b.Client.ListIdps(ctx)
	if err != nil {
		return "", err
	}
	if len(idps) == 0 {
		return "", errors.New("the network has no edge and no IdP: invite with a token (a)")
	}
	return b.Client.IdpDescriptor(ctx, idps[0].GetName(), 365*24*time.Hour)
}

func (b tuiBackend) PrepareAddDevice(ctx context.Context, valid time.Duration) (*apiv1.Effects, string, func(context.Context) (string, error), error) {
	nd, err := b.Client.PrepareAddDevice(ctx, valid)
	if err != nil {
		return nil, "", nil, err
	}
	return nd.Effects, nd.Mode, nd.Create, nil
}

// tuiMain runs `magrathea tui` (plans/20).
func tuiMain(fs *flag.FlagSet, x cmdIO) func() int {
	stderr := x.stderr
	dir := fs.String("dir", clientDefaultDir(), dirHelp)
	socket := fs.String("socket", "", socketHelpClient)
	interval := durationFlag(fs, "interval", 5*time.Second, "time between two refreshes")
	return func() int {
		if fs.NArg() != 0 {
			return 2
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			fmt.Fprintln(stderr, "magrathea tui: needs a terminal; use the CLI in scripts (magrathea admin -h)")
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		defer stop()
		// Plan 40 (ADR-0065): a device that did not join: the guided onboarding first, through the agent socket.
		{
			ob := admin.DialOnboard(frontendSocket(*socket))
			sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
			nj, err := ob.NotJoined(sctx)
			scancel()
			if err == nil && nj {
				browser := os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
				r, err := tui.RunOnboard(ctx, ob, tui.OnboardOptions{Browser: browser, Open: openBrowser})
				if err != nil {
					fmt.Fprintf(stderr, "magrathea tui: the join: %v\n", err)
					return exitCode(err)
				}
				fmt.Fprintf(x.stdout, "Joined as %s (state %s). The agent starts...\n", r.GetName(), r.GetState())
				// The agent of the joined device starts again (systemd): wait for it.
				for i := 0; i < 60; i++ {
					if nj, err := ob.NotJoined(ctx); err == nil && !nj {
						break
					}
					time.Sleep(time.Second)
				}
			}
		}
		c, err := openClient(*dir, *socket)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea tui: %v\n", err)
			return exitCode(err)
		}
		err = tui.Run(ctx, tuiBackend{c}, tui.Options{Interval: *interval, OnLogin: func() error { return saveSession(c) },
			Commands: tuiCatalog(*dir, *socket), RunRead: tuiRunRead}) // plan 55 §4: the command palette
		if err != nil {
			fmt.Fprintf(stderr, "magrathea tui: %v\n", err)
			return exitCode(err)
		}
		return 0
	}
}
