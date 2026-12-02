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
	a := agent.New(agent.Options{Dir: dir, NebulaSocket: socket, NebulaGroup: group, TunDev: tun, NoDNS: !dns,
		Log: slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))})
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	browser := !noBrowser && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")
	ui := &termUI{in: in, out: stdout, browser: browser}
	fmt.Fprintln(stdout, "Join a network (Ctrl-C cancels).")
	if _, err := onboard.Run(ctx, ui, a.OnboardEnv(runtime.GOOS, agent.ReadJoinFile, nil),
		onboard.Options{Name: name, Browser: browser, Fingerprint: want}); err != nil {
		fmt.Fprintf(stderr, "magrathea join: %v\n", err)
		return 1
	}
	return 0
}
