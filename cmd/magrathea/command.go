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
	"regexp"
	"slices"
	"strings"
)

// cmdIO is the input and the output of a command, and the context of its caller (nil: none; x.deadline uses it).
type cmdIO struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	ctx            context.Context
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
	// words is the completion of the first positional argument: the words that the function of the command reads
	// itself (consent list|show|…).
	words  []string
	hidden bool // not in the completion
	// raw: no flags; fs.Args() are the arguments as they are, also words that start with "-".
	raw bool
	// interspersed: flags can also follow the positional arguments (admin consent show <doc> -missing); a word that
	// is not a flag of the command stays an argument (a value such as -1), and so do "-" and the words after "--".
	interspersed bool
	// after runs when the command chain ends (for example the cancel of a context that the function made).
	after func()
	// renamed: the old name of a renamed command (renames); it only gives an error with the new form.
	renamed bool
	// noJSON: the command has no -json (noJSON, markNoJSON).
	noJSON bool
}

// usageCode is a result of the function of a command: exec prints the usage of the command and returns 2.
const usageCode = -2

func (c *command) sub(name string) *command {
	for _, s := range c.subs {
		if s.name == name {
			return s
		}
	}
	return nil
}

// printUsage prints the usage of c. A usage text of a command below the second word (magrathea admin user remove)
// is shortened to the lines of its words (scopedUsage), when it has such lines.
func (c *command) printUsage(path string, w io.Writer) {
	if c.usage != "" {
		text := c.usage
		if words := strings.Fields(path); len(words) > 2 {
			if s := scopedUsage(c.usage, words[:2], words[2:]); s != "" {
				text = s
			}
		}
		fmt.Fprint(w, text)
		if !strings.HasSuffix(text, "\n") {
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

// usageWord is a word of a command in a usage line (a|b: alternatives).
var usageWord = regexp.MustCompile(`^[a-z][a-z0-9-]*(\|[a-z0-9-]+)*$`)

// scopedUsage returns the first line of a usage text, the command lines that start with words (a line with an
// indent of two spaces; "a|b" and "x | y" are alternatives), their continuation lines (a larger indent), and a
// reference to the full text. Empty: no line starts with words.
func scopedUsage(text string, base, words []string) string {
	lines := strings.Split(text, "\n")
	var out []string
	keep := false
	for _, l := range lines[1:] {
		indent := len(l) - len(strings.TrimLeft(l, " "))
		rest := strings.TrimSpace(l)
		switch {
		case rest == "" || indent == 0:
			keep = false
		case indent == 2:
			keep = usageLineMatches(rest, words)
		}
		if keep && rest != "" {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return lines[0] + "\n" + strings.Join(out, "\n") + "\nAll commands: " + strings.Join(base, " ") + " -h\n"
}

// usageLineMatches reports whether a command line of a usage text starts with words.
func usageLineMatches(line string, words []string) bool {
	if i := strings.Index(line, "  "); i >= 0 {
		line = line[:i]
	}
alternatives:
	for _, alt := range strings.Split(line, " | ") {
		f := strings.Fields(alt)
		if len(f) < len(words) {
			continue
		}
		for i, w := range words {
			if !usageWord.MatchString(f[i]) || !slices.Contains(strings.Split(f[i], "|"), w) {
				continue alternatives
			}
		}
		return true
	}
	return false
}

// hiddenFlags are the flags of a shared flag set that a command does not use (showOnly): the help and the
// completion do not show them; a script that gives one still works.
var hiddenFlags = map[*flag.FlagSet]map[string]bool{}

// visibleFlags returns fs, or a copy without its hidden flags (with the same defaults).
func visibleFlags(fs *flag.FlagSet) *flag.FlagSet {
	h := hiddenFlags[fs]
	if len(h) == 0 {
		return fs
	}
	v := flag.NewFlagSet(fs.Name(), flag.ContinueOnError)
	v.SetOutput(fs.Output())
	fs.VisitAll(func(f *flag.Flag) {
		if !h[f.Name] {
			v.Var(f.Value, f.Name, f.Usage)
			v.Lookup(f.Name).DefValue = f.DefValue
		}
	})
	return v
}

// printHelp is the answer to -h: the usage of the command (or of the next command above it, below the root, with
// a usage text) and its flags.
func printHelp(chain []*command, path string, fs *flag.FlagSet, w io.Writer) {
	var owner *command
	for i := len(chain) - 1; i >= 0; i-- {
		if i == 0 && len(chain) > 1 {
			break // not the overview of all commands for a command
		}
		if c := chain[i]; c.usage != "" || i == len(chain)-1 && len(c.subs) > 0 {
			owner = c
			break
		}
	}
	if owner != nil {
		owner.printUsage(path, w)
	} else {
		fmt.Fprintf(w, "usage: %s [flags]\n", path)
	}
	fs = visibleFlags(fs)
	n := 0
	fs.VisitAll(func(*flag.Flag) { n++ })
	if n == 0 {
		return
	}
	fmt.Fprintln(w, "\nFlags:")
	out := fs.Output()
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(out)
}

// suggest returns the name of a subcommand of c that is near to word (a typo), or "".
func (c *command) suggest(word string) string {
	best, bestD := "", 3
	for _, s := range c.subs {
		if s.hidden {
			continue
		}
		if d := editDistance(word, s.name); d < bestD {
			best, bestD = s.name, d
		}
	}
	return best
}

// editDistance is the Levenshtein distance of a and b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// exec parses the flags of c and of its subcommands (all before any work, so that a wrong flag or -h needs no
// agent), then runs the function of each command of the chain, the subcommand last. With -json in args, the standard
// output of the commands is a jsonOut (jsonout.go).
func (c *command) exec(path string, args []string, x cmdIO) int {
	if !wantsJSON(args) {
		return c.execArgs(path, args, x, nil)
	}
	j := &jsonOut{out: x.stdout, tee: x.stderr}
	x.stdout = j
	return j.finish(c.execArgs(path, args, x, j))
}

// execArgs is exec; j is the jsonOut of -json (nil: no -json in args).
func (c *command) execArgs(path string, args []string, x cmdIO, j *jsonOut) int {
	asJSON := new(bool)
	if j != nil {
		asJSON = &j.on
	}
	type step struct {
		c   *command
		run func() int
	}
	var chain []step
	var cmds []*command
	for cur := c; ; {
		if j != nil {
			j.command = strings.TrimPrefix(strings.TrimPrefix(path, "magrathea"), " ")
		}
		fs := flag.NewFlagSet(path, flag.ContinueOnError)
		fs.SetOutput(x.stderr)
		var run func() int
		if cur.setup != nil {
			run = cur.setup(fs, x)
			if registerJSON(cur, fs, asJSON) && j != nil && !cur.interspersed && !cur.subRuns() {
				args = takeJSON(args, asJSON) // -json also after the arguments (the command reads its words itself)
			}
		}
		if cur.raw {
			args = append([]string{"--"}, args...)
		}
		cmds = append(cmds, cur)
		helpPath := path
		// The help comes from exec (printHelp): -h prints it on stdout, a wrong flag on stderr.
		fs.Usage = func() {}
		if err := parseArgs(fs, args, cur.interspersed); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printHelp(cmds, helpPath, fs, x.stdout)
				return 0
			}
			printHelp(cmds, helpPath, fs, x.stderr)
			return 2
		}
		fs.Usage = func() { printHelp(cmds, helpPath, fs, fs.Output()) }
		if cur.renamed {
			return renamedError(path, fs.Args(), x.stderr)
		}
		chain = append(chain, step{cur, run})
		rest := fs.Args()
		if len(cur.subs) == 0 || len(rest) == 0 {
			break
		}
		sub := cur.sub(rest[0])
		if sub == nil {
			fmt.Fprintf(x.stderr, "%s: unknown command %q\n", path, rest[0])
			if s := cur.suggest(rest[0]); s != "" {
				fmt.Fprintf(x.stderr, "Did you mean %q?\n", s)
			}
			var b strings.Builder
			cur.printUsage(path, &b)
			if strings.Count(b.String(), "\n") > 25 {
				fmt.Fprintf(x.stderr, "All commands: %s -h\n", path)
			} else {
				fmt.Fprint(x.stderr, b.String())
			}
			return 2
		}
		if !sub.runs() {
			break // words for the function of cur (for example exit use off)
		}
		cur, path, args = sub, path+" "+sub.name, rest[1:]
	}
	if j != nil {
		j.parsed()
	}
	// A group without a function of its own and without its subcommand (magrathea admin user): only the usage. The
	// functions above it do not run: they can need the agent, and the usage does not (the owner, 2026-12-10: the
	// Nix build has no agent socket).
	if last := chain[len(chain)-1]; last.run == nil && len(last.c.subs) > 0 {
		last.c.printUsage(path, x.stderr)
		return 2
	}
	for i, st := range chain {
		if st.c.after != nil {
			defer st.c.after()
		}
		code := next
		if st.run != nil {
			code = st.run()
		}
		if code == usageCode {
			st.c.printUsage(path, x.stderr)
			return 2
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

// parseArgs parses the flags of args; interspersed: also the flags after the positional arguments.
func parseArgs(fs *flag.FlagSet, args []string, interspersed bool) error {
	if !interspersed {
		return fs.Parse(args)
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			pos = append(pos, rest...) // the words after "--"
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
		// The next words up to a flag of the command are arguments too (a value such as -1).
		for len(args) > 0 && !isFlagOf(fs, args[0]) {
			pos = append(pos, args[0])
			args = args[1:]
		}
	}
	return fs.Parse(append([]string{"--"}, pos...))
}

// isFlagOf reports whether word is a flag of fs (or -h, -help, or "--").
func isFlagOf(fs *flag.FlagSet, word string) bool {
	if word == "--" {
		return true
	}
	if len(word) < 2 || word[0] != '-' {
		return false
	}
	name := strings.TrimPrefix(strings.TrimPrefix(word, "-"), "-")
	name, _, _ = strings.Cut(name, "=")
	return name == "h" || name == "help" || fs.Lookup(name) != nil
}

// helpRequested reports whether the words that a command reads itself (after its subcommand word, for example
// tunnel close -h) ask for the help: -h, -help or --help, before a "--".
func helpRequested(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "-h", "-help", "--help":
			return true
		}
	}
	return false
}

// showHelp prints the help of the command of fs (printHelp) on w; for a command that reads its words itself.
func showHelp(fs *flag.FlagSet, w io.Writer) int {
	out := fs.Output()
	fs.SetOutput(w)
	fs.Usage()
	fs.SetOutput(out)
	return 0
}

// subRuns reports whether a subcommand of c runs (runs).
func (c *command) subRuns() bool {
	for _, s := range c.subs {
		if s.runs() {
			return true
		}
	}
	return false
}

// runs reports whether c or a command below it has a function; else c is only a word for the completion.
func (c *command) runs() bool {
	if c.setup != nil || c.renamed {
		return true
	}
	for _, s := range c.subs {
		if s.runs() {
			return true
		}
	}
	return false
}

// renames are the old forms of renamed commands and their new forms, without "magrathea " (plan 67 B24, question
// 578). The old forms give an error with the new form for one release; then they go.
var renames = map[string]string{
	"admin approvals":         "admin approval",
	"admin features":          "admin feature",
	"admin features settings": "admin feature setting",
	"admin reports":           "admin report",
	"admin device settings":   "admin device setting",
	"admin node settings":     "admin node setting",
	"admin webhook set":       "admin webhook put",
	"admin backup target set": "admin backup target put",
	"admin unmanaged add":     "admin unmanaged create",
	"wireguard add":           "wireguard create",
}

// renamedFlag registers the old name of a renamed flag (plan 67 B22): it is not in the help and the completion, and it
// gives an error with the new name for one release (as the renamed commands).
func renamedFlag(fs *flag.FlagSet, old, name string) {
	fs.Func(old, "the old name of -"+name, func(string) error {
		return fmt.Errorf("the flag has a new name: -%s", name)
	})
	if hiddenFlags[fs] == nil {
		hiddenFlags[fs] = map[string]bool{}
	}
	hiddenFlags[fs][old] = true
}

// renamedCommand is the old form of a renamed command (renames): no flags, all words are its arguments.
func renamedCommand(name string) *command {
	return &command{name: name, hidden: true, raw: true, renamed: true}
}

// renamedError tells the new form of the renamed command path (with its arguments args) and returns the exit code of
// a wrong use.
func renamedError(path string, args []string, w io.Writer) int {
	old := strings.TrimPrefix(path, "magrathea ")
	if len(args) > 0 {
		if _, ok := renames[old+" "+args[0]]; ok {
			old, path, args = old+" "+args[0], path+" "+args[0], args[1:]
		}
	}
	fmt.Fprintf(w, "%s: the command has a new name: magrathea %s\n", path,
		strings.Join(append([]string{renames[old]}, args...), " "))
	return codeUsage
}

// addRenamed adds the old forms of renames below root (the commands with the path prefix) as hidden commands: an old
// form whose parent is itself an old form needs no command (renamedError reads its word).
func addRenamed(root *command, prefix string) {
	for old := range renames {
		rest, ok := strings.CutPrefix(old, prefix+" ")
		if !ok {
			continue
		}
		words := strings.Fields(rest)
		parent := root
		for _, w := range words[:len(words)-1] {
			if parent = parent.sub(w); parent == nil {
				break
			}
		}
		if parent != nil && !parent.renamed && parent.sub(words[len(words)-1]) == nil {
			parent.subs = append(parent.subs, renamedCommand(words[len(words)-1]))
		}
	}
}

// yesBelow registers the flag -yes (in p) also on each command below c that has a function, and lets their flags
// follow the arguments: -yes before and after the subcommand (question 578). p is not the variable of the -yes of c:
// the setup of a flag sets its default.
func yesBelow(c *command, p *bool, usage string) {
	for _, s := range c.subs {
		yesBelow(s, p, usage)
		if s.setup == nil || s.renamed {
			continue
		}
		inner := s.setup
		s.setup = func(fs *flag.FlagSet, x cmdIO) func() int {
			run := inner(fs, x)
			if fs.Lookup("yes") == nil {
				fs.BoolVar(p, "yes", false, usage)
				if hiddenFlags[fs] == nil { // the help shows -yes at the parent command
					hiddenFlags[fs] = map[string]bool{}
				}
				hiddenFlags[fs]["yes"] = true
			}
			return run
		}
		s.interspersed = true
	}
}

// commandValues are the completion values of the flags of commands that are not made with a values map (plan 67 B22,
// CLI-10), by the path below magrathea. addValues adds them; a path that the build does not have is skipped.
var commandValues = map[string]map[string][]string{
	"nebula":         {"firewall": {"managed", "protect", "off"}},
	"service":        {"firewall": {"managed", "protect", "off"}},
	"gateway rules":  {"mode": {"managed", "protect"}, "format": {"nft", "pf"}},
	"monitor logs":   {"level": {"debug", "info", "warn", "error"}, "node": {"all"}},
	"monitor traces": {"node": {"all"}},
}

// addValues adds commandValues to the commands below root.
func addValues(root *command) {
	for path, vals := range commandValues {
		c := root
		for _, w := range strings.Fields(path) {
			if c = c.sub(w); c == nil {
				break
			}
		}
		if c == nil {
			continue
		}
		if c.values == nil {
			c.values = map[string][]string{}
		}
		for f, v := range vals {
			c.values[f] = v
		}
	}
}

// withValues sets the completion values of the flags of c.
func withValues(values map[string][]string, c *command) *command {
	c.values = values
	return c
}

// leaf is a command without subcommands.
func leaf(name string, setup func(fs *flag.FlagSet, x cmdIO) func() int) *command {
	return &command{name: name, setup: setup}
}

// group is a command with only subcommands.
func group(name string, subs ...*command) *command {
	return &command{name: name, subs: subs}
}
