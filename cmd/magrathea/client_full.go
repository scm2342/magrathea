//go:build !magrathea_agent

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/admin"
)

// The client of the admin commands (the full build only; plan 41 §2.5).

// clientCtx is the client and the context of the commands through the agent (admin, change, monitor): the
// function of the parent command opens them, its subcommands use them.
type clientCtx struct {
	c      *admin.Client
	ctx    context.Context
	cancel context.CancelFunc
	yes    bool // -yes of the parent command (question 578: also before the subcommand)
}

func (st *clientCtx) done() {
	if st.cancel != nil {
		st.cancel()
	}
}

// clientLeaf is a subcommand that uses the client of st. errUsage prints the lines of the command in usage (exit
// code 2), another error is printed with the prefix (exitCode).
func clientLeaf(name, prefix, usage string, st *clientCtx,
	setup func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error) *command {
	var c *command
	c = leaf(name, func(fs *flag.FlagSet, x cmdIO) func() int {
		run := setup(fs, st, x)
		return func() int {
			// The word of a subcommand (admin backup recipients): the subcommand runs, not the work of c.
			if a := fs.Args(); len(a) > 0 {
				if sub := c.sub(a[0]); sub != nil && sub.runs() {
					return next
				}
			}
			err := run()
			if errors.Is(err, errUsage) {
				return usageCode // the lines of this command in usage (printUsage)
			}
			result := takeResult(x.stdout)
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					fmt.Fprintf(x.stderr, "%s: %s\n", prefix, deadlineText(err)) // plan 67 B2: the next step
					return exitCode(err)
				}
				fmt.Fprintf(x.stderr, "%s: %s\n", prefix, cliText(err)) // plan 67 B8: the next step
				return exitCode(err)
			}
			return result // question 431: codeWaits when the change set waits for approvals
		}
	})
	c.usage = usage
	c.interspersed = true
	return c
}

// describe returns the flags of c (for the completion and its test): a FlagSet that is not parsed.
func (c *command) describe() *flag.FlagSet {
	fs := flag.NewFlagSet(c.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if c.setup != nil {
		c.setup(fs, cmdIO{stdin: strings.NewReader(""), stdout: io.Discard, stderr: io.Discard})
	}
	return fs
}

// flagKind is the completion of the value of a flag: the name of the value in its usage (`file`, `dir`).
func flagKind(f *flag.Flag) argKind {
	name, _ := flag.UnquoteUsage(f)
	switch {
	case name == "dir" || strings.HasSuffix(name, " dir"):
		return argDir
	case name == "file" || strings.HasSuffix(name, " file"):
		return argFile
	}
	return argNone
}

// isBool reports whether a flag needs no value.
func isBool(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// readToken reads a secret token from a file (empty name: no token).
func readToken(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("%s is empty", file)
	}
	return t, nil
}

var errUsage = errors.New("usage")

// durationValue is a duration flag that also accepts days ("30d"), the same as the flags of the idle limits and of
// the unmanaged devices (parseDays). Its default prints short: 24h, 90m, 365d.
type durationValue time.Duration

func (d *durationValue) Set(s string) error {
	v, err := parseDays(s)
	if err != nil {
		return errors.New("a duration such as 90m, 24h or 30d")
	}
	*d = durationValue(v)
	return nil
}

func (d *durationValue) String() string { return shortDuration(time.Duration(*d)) }

// shortDuration prints d without zero units: 24h, 1h30m, 90s; whole days from 2 days: 7d.
func shortDuration(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= 2*day && d%day == 0 {
		return fmt.Sprintf("%dd", d/day)
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// durationFlag is fs.Duration with durationValue: the value can also be days. The help names the type duration.
func durationFlag(fs *flag.FlagSet, name string, value time.Duration, usage string) *time.Duration {
	d := value
	if !strings.Contains(usage, "`") {
		usage += "; a `duration` such as 24h or 30d"
	}
	fs.Var((*durationValue)(&d), name, usage)
	return &d
}
