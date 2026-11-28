package main

// The command tree of the binary. The dispatcher (exec) and the shell completion use the same tree, so that the
// completion has each command and each flag of the parser, and only these: the flags come from the setup function
// of each command, not from a second list.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/scm2342/magrathea/internal/admin"
)

// cmdIO is the input and the output of a command.
type cmdIO struct {
	stdin          io.Reader
	stdout, stderr io.Writer
}

// next is the result of the run function of a command with subcommands: continue with the subcommand.
const next = -1

// command is one command of the tree.
type command struct {
	name string
	// setup registers the flags of the command on fs and returns the function that runs it after the parse (fs.Args()
	// are the arguments). It must do nothing else: the completion calls it with a FlagSet that it does not parse, and
	// a cmdIO without input. nil: a command without flags and without own work (only subcommands).
	setup func(fs *flag.FlagSet, x cmdIO) func() int
	// subs are the subcommands. A command with subcommands runs its own function first (it returns next to
	// continue, or an exit code); without a subcommand word, its function must return an exit code (else usage).
	subs []*command
	// usage is printed for a wrong or missing subcommand (default: a list of the subcommands).
	usage string
	// args is the completion of the positional arguments; values the completion of the values of flags.
	args   argKind
	values map[string][]string
	hidden bool // not in the completion
	// raw: no flags; fs.Args() are the arguments as they are, also words that start with "-".
	raw bool
	// after runs when the command chain ends (for example the cancel of a context that the function made).
	after func()
}

func (c *command) sub(name string) *command {
	for _, s := range c.subs {
		if s.name == name {
			return s
		}
	}
	return nil
}

func (c *command) printUsage(path string, w io.Writer) {
	if c.usage != "" {
		fmt.Fprint(w, c.usage)
		if !strings.HasSuffix(c.usage, "\n") {
			fmt.Fprintln(w)
		}
		return
	}
	var names []string
	for _, s := range c.subs {
		if !s.hidden {
			names = append(names, s.name)
		}
	}
	fmt.Fprintf(w, "usage: %s %s\n", path, strings.Join(names, "|"))
}

// exec parses the flags of c and of its subcommands (all before any work, so that a wrong flag or -h needs no
// agent), then runs the function of each command of the chain, the subcommand last.
func (c *command) exec(path string, args []string, x cmdIO) int {
	type step struct {
		c   *command
		run func() int
	}
	var chain []step
	for cur := c; ; {
		fs := flag.NewFlagSet(path, flag.ContinueOnError)
		fs.SetOutput(x.stderr)
		var run func() int
		if cur.setup != nil {
			run = cur.setup(fs, x)
		}
		if cur.raw {
			args = append([]string{"--"}, args...)
		}
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		chain = append(chain, step{cur, run})
		rest := fs.Args()
		if len(cur.subs) == 0 || len(rest) == 0 {
			break
		}
		sub := cur.sub(rest[0])
		if sub == nil {
			fmt.Fprintf(x.stderr, "%s: unknown command %q\n", path, rest[0])
			cur.printUsage(path, x.stderr)
			return 2
		}
		if !sub.runs() {
			break // words for the function of cur (for example exit use off)
		}
		cur, path, args = sub, path+" "+sub.name, rest[1:]
	}
	for i, st := range chain {
		if st.c.after != nil {
			defer st.c.after()
		}
		code := next
		if st.run != nil {
			code = st.run()
		}
		if code != next {
			return code
		}
		if i == len(chain)-1 {
			st.c.printUsage(path, x.stderr)
			return 2
		}
	}
	return 2
}

// runs reports whether c or a command below it has a function; else c is only a word for the completion.
func (c *command) runs() bool {
	if c.setup != nil {
		return true
	}
	for _, s := range c.subs {
		if s.runs() {
			return true
		}
	}
	return false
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

// leaf is a command without subcommands.
func leaf(name string, setup func(fs *flag.FlagSet, x cmdIO) func() int) *command {
	return &command{name: name, setup: setup}
}

// group is a command with only subcommands.
func group(name string, subs ...*command) *command {
	return &command{name: name, subs: subs}
}

// clientCtx is the client and the context of the commands through the agent (admin, change, monitor): the
// function of the parent command opens them, its subcommands use them.
type clientCtx struct {
	c      *admin.Client
	ctx    context.Context
	cancel context.CancelFunc
}

func (st *clientCtx) done() {
	if st.cancel != nil {
		st.cancel()
	}
}

// clientLeaf is a subcommand that uses the client of st. errUsage prints the usage (exit code 2), another error
// is printed with the prefix (exit code 1).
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
				fmt.Fprint(x.stderr, usage)
				return 2
			}
			if err != nil {
				fmt.Fprintf(x.stderr, "%s: %v\n", prefix, err)
				return 1
			}
			return 0
		}
	})
	return c
}
