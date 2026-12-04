//go:build !magrathea_agent

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/gui"
)

// guiBackend is the client library for the GUI: a login replaces the old session (as for the TUI).
type guiBackend struct{ *admin.Client }

func (b guiBackend) Login(ctx context.Context, login, password, code, recovery string) error {
	b.Session = nil
	return b.Client.Login(ctx, login, password, code, recovery)
}

// WhoAmI: when the node refuses the session (for example after `magrathea logout` in a terminal, or an expired
// session), the GUI drops it and asks again without it: the login page then has the login of the owner.
func (b guiBackend) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	who, err := b.Client.WhoAmI(ctx)
	if connect.CodeOf(err) == connect.CodeUnauthenticated && b.Session != nil {
		b.Session = nil
		return b.Client.WhoAmI(ctx)
	}
	return who, err
}

func (b guiBackend) LoginWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error {
	b.Session = nil
	return b.Client.LoginWebAuthn(ctx, challenge, response)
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
	return p.Effects, guiPrepared{p}, nil
}

// guiPrepared is an admin.Prepared that can also wait for a passkey assertion (gui.PasskeyPending, F21).
type guiPrepared struct{ *admin.Prepared }

func (p guiPrepared) Begin(ctx context.Context) (gui.Asserted, error) { return p.Prepared.Begin(ctx) }

func (b guiBackend) PrepareDecision(ctx context.Context, id string, reviewed []byte, approve bool) (gui.Decision, error) {
	return b.Client.PrepareDecision(ctx, id, reviewed, approve)
}

// guiMain runs `magrathea gui` (plans/29): the local web GUI on the loopback addresses.
func guiMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	dir := fs.String("dir", clientDefaultDir(), "state `dir`ectory of the agent of this device")
	socket := fs.String("socket", "", "agent socket `file` (default "+defaultSocket+"; the key in -dir if this user can read it)")
	noBrowser := fs.Bool("no-browser", false, "only print the link; do not open the browser")
	idle := fs.Duration("idle-stop", 12*time.Hour, "stop after this time without a request (0: never)")
	return func() int {
		if fs.NArg() != 0 {
			return 2
		}
		// Plan 40 step e: a device that did not join: the page "Join a network" first, then the GUI of the device.
		if ob := admin.DialOnboard(frontendSocket(*socket)); notJoined(ob) {
			if code, joined := guiJoin(ob, stdout, stderr, *noBrowser); !joined {
				return code
			}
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
}

// webauthnLogin is `magrathea login -webauthn` (plans/13, plans/29): the TUI and the CLI have no cgo for a security
// key; the local web GUI does the login in the browser and writes the session file of this user.
func webauthnLogin(c *admin.Client, noBrowser bool, stdout, stderr io.Writer) int {
	c.Session = nil // a new login: the check at the end must see this login, not an older session
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 5*time.Minute)
	defer stop()
	s, err := gui.New(guiBackend{c}, gui.Options{OnLogin: func() error { return saveSession(c) }, LoginOnly: true,
		Done: stop, IdleStop: -1})
	if err != nil {
		fmt.Fprintf(stderr, "magrathea login: %v\n", err)
		return 1
	}
	ls, err := s.Listen()
	if err != nil {
		fmt.Fprintf(stderr, "magrathea login: %v\n", err)
		return 1
	}
	u := s.URL()
	fmt.Fprintf(stdout, "Log in with a passkey in the browser: %s\nThe link is valid once and for 60 seconds.\n", u)
	if !noBrowser {
		if err := openBrowser(u); err != nil {
			fmt.Fprintf(stderr, "magrathea login: open the link in your browser (%v)\n", err)
		}
	}
	if err := s.Serve(ctx, ls); err != nil {
		fmt.Fprintf(stderr, "magrathea login: %v\n", err)
		return 1
	}
	if c.Session == nil {
		fmt.Fprintln(stderr, "magrathea login: no login (5 minutes, or stopped)")
		return 1
	}
	fmt.Fprintln(stdout, "Logged in.")
	return 0
}

// notJoined reports whether the agent of the socket is in the mode "not joined" (plan 40).
func notJoined(ob *admin.OnboardSocket) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	nj, err := ob.NotJoined(ctx)
	return err == nil && nj
}

// guiJoin serves the page "Join a network" until the device joined, then waits for the agent of the joined device.
func guiJoin(ob *admin.OnboardSocket, stdout, stderr io.Writer, noBrowser bool) (int, bool) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	joined := false
	s, err := gui.New(nil, gui.Options{Onboard: ob, Joined: func() { joined = true; cancel() },
		Log: slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))})
	if err != nil {
		fmt.Fprintf(stderr, "magrathea gui: %v\n", err)
		return 1, false
	}
	ls, err := s.Listen()
	if err != nil {
		fmt.Fprintf(stderr, "magrathea gui: %v\n", err)
		return 1, false
	}
	u := s.URL()
	fmt.Fprintf(stdout, "This device did not join a network. Join it in the browser: %s\n", u)
	if !noBrowser {
		if err := openBrowser(u); err != nil {
			fmt.Fprintf(stderr, "magrathea gui: open the link in your browser (%v)\n", err)
		}
	}
	if err := s.Serve(ctx, ls); err != nil {
		fmt.Fprintf(stderr, "magrathea gui: %v\n", err)
		return 1, false
	}
	if !joined {
		return 0, false
	}
	fmt.Fprintln(stdout, "The device joined. The GUI of the device starts...")
	for i := 0; i < 60 && notJoined(ob); i++ {
		time.Sleep(time.Second)
	}
	return 0, true
}
