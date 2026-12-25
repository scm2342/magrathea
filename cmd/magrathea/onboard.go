package main

// The guided onboarding in a terminal (plan 40 step a, ADR-0065): `magrathea join` and `magrathea up` without an
// argument on a terminal.

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/devclient"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/onboard"
)

// termUI is the UI of the engine in a terminal.
type termUI struct {
	in      *bufio.Reader
	out     io.Writer
	browser bool // open the link of the IdP in the browser of this computer
}

func (u *termUI) Ask(ctx context.Context, q onboard.Question) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	fmt.Fprintln(u.out)
	for _, l := range q.Detail {
		fmt.Fprintln(u.out, l)
	}
	if q.Step == onboard.StepConfirm {
		fmt.Fprintf(u.out, "%s [y/N] ", q.Text)
		line, err := readTermLine(u.in)
		if err != nil {
			return "", err
		}
		if a := strings.ToLower(line); a == "y" || a == "yes" {
			return "yes", nil
		}
		return "no", nil
	}
	if len(q.Choices) > 0 {
		fmt.Fprintln(u.out, q.Text)
		def := 1
		for i, c := range q.Choices {
			fmt.Fprintf(u.out, "  %d) %s\n", i+1, c.Label)
			if c.Value == q.Default {
				def = i + 1
			}
		}
		for {
			fmt.Fprintf(u.out, "Your choice [%d]: ", def)
			line, err := readTermLine(u.in)
			if err != nil {
				return "", err
			}
			if line == "" {
				return q.Choices[def-1].Value, nil
			}
			if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(q.Choices) {
				return q.Choices[n-1].Value, nil
			}
			fmt.Fprintf(u.out, "Give a number from 1 to %d.\n", len(q.Choices))
		}
	}
	if q.Default != "" {
		fmt.Fprintf(u.out, "%s [%s]: ", q.Text, q.Default)
	} else {
		fmt.Fprintf(u.out, "%s: ", q.Text)
	}
	return readTermLine(u.in)
}

func (u *termUI) Tell(n onboard.Notice) {
	fmt.Fprintln(u.out, n.Text)
	if n.URL != "" {
		fmt.Fprintf(u.out, "  %s\n", n.URL)
	}
	if n.Code != "" {
		fmt.Fprintf(u.out, "  Code: %s\n", n.Code)
	}
	if n.Step == onboard.StepWait && n.URL != "" && n.Code == "" && u.browser {
		if err := openBrowser(n.URL); err != nil {
			fmt.Fprintf(u.out, "Open the link in a browser on this computer (%v).\n", err)
		}
	}
}

// readTermLine reads one line of the terminal (at most maxJoinText bytes), without the spaces around it.
func readTermLine(in *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := in.ReadByte()
		if err == io.EOF && len(b) > 0 || c == '\n' && err == nil {
			break
		}
		if err != nil {
			return "", err
		}
		if len(b) == maxJoinText {
			return "", fmt.Errorf("longer than %d bytes", maxJoinText)
		}
		b = append(b, c)
	}
	return strings.TrimSpace(string(b)), nil
}

// guidedJoin runs the guided onboarding of `magrathea join` in the terminal.
func guidedJoin(in *bufio.Reader, stdout, stderr io.Writer, dir, socket, group, tun string, dns bool, name, fingerprint string,
	noBrowser bool) int {
	if name == "" {
		h, _ := os.Hostname()
		name = strings.ToLower(strings.Split(h, ".")[0])
	}
	var want []byte
	if fingerprint != "" {
		want, _ = hex.DecodeString(normalHex(fingerprint))
	}
	a := agent.New(agent.Options{Dir: dir, NebulaSocket: socket, NebulaRunDir: nebulaRunDir(socket), NebulaGroup: group, TunDev: tun, NoDNS: !dns,
		Log: slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))})
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	browser := !noBrowser && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")
	ui := &termUI{in: in, out: stdout, browser: browser}
	fmt.Fprintln(stdout, "Join a network (Ctrl-C cancels).")
	if _, err := onboard.Run(ctx, ui, a.OnboardEnv(runtime.GOOS, agent.ReadJoinFile, nil),
		onboard.Options{Name: name, Browser: browser, Fingerprint: want}); err != nil {
		fmt.Fprintf(stderr, "magrathea join: %v\n", err)
		return exitCode(err)
	}
	return 0
}

// socketJoinOptions are the options of a join through the agent socket.
type socketJoinOptions struct {
	Input       string // the invitation (the content of a join file) or the domain; empty: the engine asks
	Name        string // the answer to the question of the name (empty: ask, or the default)
	Fingerprint string // the expected fingerprint (hex): the confirmation needs no answer of the user
	Yes         bool   // confirm without a question
	Interactive bool   // a terminal: the other questions go to the user
	Browser     bool   // open the links of the IdP in a browser of this computer
	// The method of the flags (release 0.44): "oidc", "request" or empty (the engine asks).
	Method                string
	Idp                   string
	Web, Device           bool
	ClaimName, ClaimEmail *string // -request: the claims of the flags (no question)
	AcceptDocuments       bool
}

// startRequest is the start of the guided onboarding of the agent for the options.
func (o socketJoinOptions) startRequest() *localv1.StartOnboardRequest {
	var fp []byte
	if o.Fingerprint != "" {
		fp, _ = hex.DecodeString(normalHex(o.Fingerprint))
	}
	return &localv1.StartOnboardRequest{Input: o.Input, Name: o.Name, Fingerprint: fp, Browser: o.Browser,
		Method: o.Method, Idp: o.Idp, Web: o.Web, Device: o.Device, ClaimName: o.ClaimName, ClaimEmail: o.ClaimEmail,
		AcceptDocuments: o.AcceptDocuments}
}

// socketJoin runs the join as a session of the agent in the mode "not joined" (S-64 of SR-2026-12-02b, ADR-0065):
// the agent makes the keys, encrypted with its credentials. ok is false when the socket has no such agent (the
// caller then joins as before).
func socketJoin(ctx context.Context, path string, in *bufio.Reader, stdout, stderr io.Writer,
	o socketJoinOptions) (code int, ok bool) {
	s := devclient.DialOnboard(path)
	if nj, err := s.NotJoined(ctx); err != nil || !nj {
		return 0, false
	}
	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()
	session, err := s.Start(ctx, o.startRequest())
	if err != nil {
		fmt.Fprintf(stderr, "magrathea join: %v\n", err)
		return exitCode(err), true
	}
	ui := &termUI{in: in, out: stdout, browser: o.Browser}
	fail := func(err error) (int, bool) {
		cctx, ccancel := deadline(5 * time.Second)
		defer ccancel()
		_ = s.Cancel(cctx, session)
		fmt.Fprintf(stderr, "magrathea join: %v\n", err)
		return exitCode(err), true
	}
	var after uint64
	for {
		r, err := s.Watch(ctx, session, after)
		if err != nil {
			return fail(err)
		}
		after = r.GetSeq()
		for _, n := range r.GetNotices() {
			ui.Tell(onboard.Notice{Step: onboard.Step(n.GetStep()), Text: n.GetText(), URL: n.GetUrl(), Code: n.GetCode()})
		}
		if r.GetDone() {
			if r.GetError() != "" {
				fmt.Fprintf(stderr, "magrathea join: %s\n", r.GetError())
				return 1, true
			}
			// The line of the join without the agent: scripts read it.
			fmt.Fprintf(stdout, "Joined as %s (%s). State: %s. Verification code: %s\n", r.GetName(),
				r.GetDeviceId(), r.GetState(), r.GetVerificationCode())
			return 0, true
		}
		q := r.GetQuestion()
		if q == nil {
			continue
		}
		answer, err := socketAnswer(ctx, q, ui, o)
		if err != nil {
			return fail(err)
		}
		if err := s.Answer(ctx, session, q.GetId(), answer); err != nil {
			return fail(err)
		}
	}
}

// socketAnswer answers a question of the engine: from the flags (the name, -yes, -fingerprint), else on the terminal.
func socketAnswer(ctx context.Context, q *localv1.OnboardQuestion, ui *termUI, o socketJoinOptions) (string, error) {
	step := onboard.Step(q.GetStep())
	switch {
	case step == onboard.StepName && o.Name != "":
		return o.Name, nil
	case step == onboard.StepConfirm && (o.Yes || o.Fingerprint != ""):
		// The engine compared the fingerprint (-fingerprint) before it asks; the lines go to the log of the join.
		for _, l := range q.GetDetail() {
			fmt.Fprintln(ui.out, l)
		}
		return "yes", nil
	case !o.Interactive:
		return "", fmt.Errorf("the join needs an answer (%s): run it in a terminal, or give the flags", q.GetText())
	}
	oq := onboard.Question{Step: step, Text: q.GetText(), Default: q.GetDefault(), Detail: q.GetDetail(),
		Optional: q.GetOptional()}
	for _, c := range q.GetChoices() {
		oq.Choices = append(oq.Choices, onboard.Choice{Value: c.GetValue(), Label: c.GetLabel()})
	}
	return ui.Ask(ctx, oq)
}
