package tui

// The command palette (plan 55 §4): the commands of the CLI as forms. The description of each command is the command
// tree of the CLI (cmd/magrathea gives it in Options.Commands): its path, its synopsis and its flags. A read runs in
// the TUI (Options.RunRead) and the TUI shows its output; a change runs as the CLI command in the terminal
// (Options.Exec), with the review, the confirmation and the step-up of the CLI.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"unicode"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// Command is a command of the CLI in the palette.
type Command struct {
	Path     string   // the words of the command, for example "admin user create"
	Area     string   // the group of the palette, for example "admin user"
	Synopsis string   // the line of the usage text (empty: none)
	Words    []string // the arguments of the CLI before the flags (the path with the flags of its groups)
	Flags    []Flag
	Read     bool // the command only reads: it runs in the TUI, and the TUI shows its output
}

// Flag is a flag of a command: a field of its form.
type Flag struct {
	Name, Usage, Default string
	Bool                 bool
}

// palette is the list of the commands with a filter.
type palette struct {
	filter textinput.Model
	cursor int
	name   string // the name of the selected object of the tab (the first argument of a form)
}

// cmdForm is the form of one command: the positional arguments, then a field for each flag.
type cmdForm struct {
	cmd    Command
	fields []textinput.Model // 0: the arguments; then one for each flag
	bools  []bool            // the values of the bool flags (the index of the flag)
	focus  int
	err    string
}

// cmdOutput is the output of a read.
type cmdOutput struct {
	title string
	lines []string
	top   int
}

type readDoneMsg struct {
	title string
	out   string
	code  int
}

type execDoneMsg struct {
	title string
	err   error
}

// commands are the commands of the palette that match the filter: each word of the filter is in the path or in the
// synopsis. First the commands that have each word as a word of their path, then the ones with each word in the path,
// then the others: Enter takes the first one.
func (m *model) commands() []Command {
	words := strings.Fields(strings.ToLower(m.pal.filter.Value()))
	all := func(has func(w string) bool) bool {
		return !slices.ContainsFunc(words, func(w string) bool { return !has(w) })
	}
	var exact, inPath, others []Command
	for _, c := range m.o.Commands {
		path := strings.ToLower(c.Path)
		parts, text := strings.Fields(path), path+" "+strings.ToLower(c.Synopsis)
		switch {
		case all(func(w string) bool { return slices.Contains(parts, w) }):
			exact = append(exact, c)
		case all(func(w string) bool { return strings.Contains(path, w) }):
			inPath = append(inPath, c)
		case all(func(w string) bool { return strings.Contains(text, w) }):
			others = append(others, c)
		}
	}
	return slices.Concat(exact, inPath, others)
}

// openPalette opens the palette; the selected object of the list is the first argument of the form.
func (m *model) openPalette() tea.Cmd {
	if len(m.o.Commands) == 0 {
		m.notice = "The command palette is not available here."
		return nil
	}
	f := newInput()
	f.Prompt = ": "
	f.Placeholder = "the words of a command, for example user create"
	f.Focus()
	m.pal = &palette{filter: f, name: m.selectedName()}
	return textinput.Blink
}

// selectedName is the name of the selected device, user or group of a list ("" elsewhere).
func (m *model) selectedName() string {
	if !m.isList() {
		return ""
	}
	rows := m.rows()
	c := m.cursor[m.active]
	if c < 0 || c >= len(rows) {
		return ""
	}
	switch it := rows[c].item.(type) {
	case *apiv1.Device:
		return it.GetName()
	case *apiv1.User:
		return it.GetLogin()
	case *apiv1.Group:
		return it.GetName()
	}
	return ""
}

func (m *model) updatePalette(msg tea.Msg) (tea.Model, tea.Cmd) {
	k, ok := msg.(tea.KeyPressMsg)
	if !ok {
		var c tea.Cmd
		m.pal.filter, c = m.pal.filter.Update(msg)
		return m, c
	}
	list := m.commands()
	switch k.String() {
	case "esc":
		m.pal = nil
		return m, nil
	case "down", "ctrl+n":
		m.pal.cursor = min(m.pal.cursor+1, max(len(list)-1, 0))
		return m, nil
	case "up", "ctrl+p":
		m.pal.cursor = max(m.pal.cursor-1, 0)
		return m, nil
	case "enter":
		if m.pal.cursor < len(list) {
			m.form = newForm(list[m.pal.cursor], m.pal.name)
			return m, textinput.Blink
		}
		return m, nil
	}
	var c tea.Cmd
	m.pal.filter, c = m.pal.filter.Update(msg)
	m.pal.cursor = 0
	return m, c
}

func (m *model) paletteView() []string {
	list := m.commands()
	out := []string{stTitle.Render("Commands") + stDim.Render(fmt.Sprintf("  %d of %d", len(list), len(m.o.Commands))),
		m.pal.filter.View(), ""}
	h := max(m.bodyHeight()-len(out)-2, 3)
	first := max(m.pal.cursor-h+1, 0)
	area := ""
	for i := first; i < len(list) && i < first+h; i++ {
		c := list[i]
		if c.Area != area && i > first {
			out = append(out, "")
		}
		area = c.Area
		line := "  " + c.Path
		if c.Synopsis != "" {
			line += stDim.Render("  " + c.Synopsis)
		}
		if i == m.pal.cursor {
			line = stCursor.Render("> " + c.Path)
		}
		out = append(out, line)
	}
	if m.pal.cursor < len(list) {
		c := list[m.pal.cursor]
		kind := "a change: it runs in the terminal, with the review and the step-up of the CLI"
		if c.Read {
			kind = "a read: the TUI shows its output"
		}
		out = append(out, "", stDim.Render("magrathea "+c.Path+" · "+kind))
	}
	return out
}

func newForm(c Command, name string) *cmdForm {
	f := &cmdForm{cmd: c, bools: make([]bool, len(c.Flags))}
	args := newInput()
	args.Prompt = ""
	args.Placeholder = "the arguments (see the synopsis)"
	args.SetValue(name)
	f.fields = append(f.fields, args)
	for i, fl := range c.Flags {
		t := newInput()
		t.Prompt = ""
		if fl.Bool {
			f.bools[i] = fl.Default == "true"
		} else {
			t.Placeholder = fl.Default
		}
		f.fields = append(f.fields, t)
	}
	f.fields[0].Focus()
	return f
}

// argv is the command line of the form: the words, the flags that differ from their default, then the arguments.
func (f *cmdForm) argv() ([]string, error) {
	out := append([]string{}, f.cmd.Words...)
	for i, fl := range f.cmd.Flags {
		if fl.Bool {
			if f.bools[i] != (fl.Default == "true") {
				out = append(out, fmt.Sprintf("-%s=%v", fl.Name, f.bools[i]))
			}
			continue
		}
		if v := f.fields[i+1].Value(); v != "" {
			out = append(out, "-"+fl.Name+"="+v)
		}
	}
	args, err := splitArgs(f.fields[0].Value())
	if err != nil {
		return nil, err
	}
	if len(args) > 0 && strings.HasPrefix(args[0], "-") {
		out = append(out, "--")
	}
	return append(out, args...), nil
}

// splitArgs splits the arguments at spaces; quotes ("…" or '…') keep spaces in one argument.
func splitArgs(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	in, quote := false, rune(0)
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(r)
		case r == '"' || r == '\'':
			quote, in = r, true
		case unicode.IsSpace(r):
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if quote != 0 {
		return nil, errors.New("a quote is not closed")
	}
	if in {
		out = append(out, cur.String())
	}
	return out, nil
}

func (m *model) updateForm(msg tea.Msg) (tea.Model, tea.Cmd) {
	f := m.form
	k, ok := msg.(tea.KeyPressMsg)
	if ok {
		switch k.String() {
		case "esc":
			m.form = nil
			return m, nil
		case "tab", "down":
			f.move(1)
			return m, nil
		case "shift+tab", "up":
			f.move(-1)
			return m, nil
		case "space":
			if i := f.focus - 1; i >= 0 && f.cmd.Flags[i].Bool {
				f.bools[i] = !f.bools[i]
				return m, nil
			}
		case "enter":
			argv, err := f.argv()
			if err != nil {
				f.err = errText(err)
				return m, nil
			}
			m.form, m.pal = nil, nil
			return m, m.runCommand(f.cmd, argv)
		}
		if i := f.focus - 1; i >= 0 && f.cmd.Flags[i].Bool {
			return m, nil // a bool flag: only space changes it
		}
	}
	var c tea.Cmd
	f.fields[f.focus], c = f.fields[f.focus].Update(msg)
	f.err = ""
	return m, c
}

func (f *cmdForm) move(n int) {
	f.fields[f.focus].Blur()
	f.focus = (f.focus + n + len(f.fields)) % len(f.fields)
	f.fields[f.focus].Focus()
}

// formView is the form of a command. In a low terminal the fields scroll with the focus; the help of the flag, the
// command line and the error stay at the bottom and wrap (plan 67 B25, TUI-19).
func (m *model) formView() []string {
	f := m.form
	w := max(m.w-2, 20)
	head := []string{stTitle.Render("magrathea " + f.cmd.Path)}
	if f.cmd.Synopsis != "" {
		for _, l := range wrap(f.cmd.Synopsis, w) {
			head = append(head, stDim.Render(l))
		}
	}
	head = append(head, "")
	label := func(i int, text string) string {
		if i == f.focus {
			return stCursor.Render("> " + text)
		}
		return "  " + text
	}
	fields := []string{label(0, "Arguments: ") + f.fields[0].View()}
	for i, fl := range f.cmd.Flags {
		v := f.fields[i+1].View()
		if fl.Bool {
			v = "[ ]"
			if f.bools[i] {
				v = "[x]"
			}
		}
		fields = append(fields, label(i+1, "-"+fl.Name+": ")+v)
	}
	bottom := []string{""}
	add := func(text string, st lipgloss.Style) {
		for _, l := range wrap(text, w) {
			bottom = append(bottom, st.Render(l))
		}
	}
	if f.focus > 0 {
		add(textsafe.Clean(f.cmd.Flags[f.focus-1].Usage), stDim)
	}
	if argv, err := f.argv(); err == nil {
		add("magrathea "+strings.Join(argv, " "), stDim)
	}
	if f.err != "" {
		add("✗ "+f.err, stErr)
	}
	h := m.bodyHeight()
	room := h - len(head) - len(bottom)
	if room < 3 { // a very low terminal: only the title stays at the top
		head = head[:1]
		room = h - 1 - len(bottom)
	}
	room = max(room, 1)
	if len(fields) > room {
		top := min(max(f.focus-room/2, 0), len(fields)-room)
		shown := slices.Clone(fields[top : top+room])
		if top > 0 && room >= 3 { // the focus is in the middle: the marks do not hide it
			shown[0] = stDim.Render(fmt.Sprintf("  ↑ %d more", top))
		}
		if end := top + room; end < len(fields) && room >= 3 {
			shown[len(shown)-1] = stDim.Render(fmt.Sprintf("  ↓ %d more", len(fields)-end))
		}
		fields = shown
	}
	return append(append(head, fields...), bottom...)
}

// runCommand runs a read in the TUI, or gives the terminal to a change.
func (m *model) runCommand(c Command, argv []string) tea.Cmd {
	title := "magrathea " + strings.Join(argv, " ")
	if c.Read && m.o.RunRead != nil {
		run := m.o.RunRead
		return m.longAction("Running "+title, true, m.o.Timeout, func(ctx context.Context) tea.Msg {
			out, code := run(ctx, argv)
			return readDoneMsg{title: title, out: out, code: code}
		})
	}
	exe := m.o.Exec
	if exe == nil {
		exe = execInTerminal
	}
	return exe(argv, func(err error) tea.Msg { return execDoneMsg{title: title, err: err} })
}

// execInTerminal runs the CLI in the terminal; at the end it waits for Enter, so that the user can read the output.
func execInTerminal(argv []string, done func(error) tea.Msg) tea.Cmd {
	self, err := os.Executable()
	if err != nil {
		return func() tea.Msg { return done(err) }
	}
	script := `"$0" "$@"; code=$?; printf '\n(exit code %s) Press Enter to go back to the TUI. ' "$code"; read _; exit $code`
	c := exec.Command("/bin/sh", append([]string{"-c", script, self}, argv...)...) // #nosec G204: the own binary
	return tea.ExecProcess(c, func(err error) tea.Msg { return done(err) })
}

func (m *model) readDone(msg readDoneMsg) (tea.Model, tea.Cmd) {
	// The output has text of other parties (F33); S-500 (SR-2026-12-23): the lines stay.
	text := textsafe.CleanLines(strings.TrimRight(msg.out, "\n"))
	lines := strings.Split(text, "\n")
	if msg.code != 0 {
		lines = append(lines, "", fmt.Sprintf("(exit code %d)", msg.code))
	}
	m.out = &cmdOutput{title: msg.title, lines: lines}
	return m, nil
}

func (m *model) execDone(msg execDoneMsg) (tea.Model, tea.Cmd) {
	// The CLI printed its result in the terminal. An exit code is not always an error (3: proposed, it waits for an
	// approval), so the status line only names it; a refresh shows the new state.
	var ee *exec.ExitError
	switch {
	case errors.As(msg.err, &ee):
		m.notice = fmt.Sprintf("%s: exit code %d", msg.title, ee.ExitCode())
	case msg.err != nil:
		m.notice = msg.title + ": " + errText(msg.err)
	default:
		m.notice = "Done: " + msg.title
	}
	return m, m.refresh()
}

func (m *model) updateOutput(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	o := m.out
	last := max(len(o.lines)-m.bodyHeight()+2, 0)
	switch k.String() {
	case "esc", "q", "enter":
		m.out = nil
	case "down", "j":
		o.top = min(o.top+1, last)
	case "up", "k":
		o.top = max(o.top-1, 0)
	case "pgdown", "ctrl+d", "space":
		o.top = min(o.top+m.bodyHeight()/2, last)
	case "pgup", "ctrl+u":
		o.top = max(o.top-m.bodyHeight()/2, 0)
	case "home", "g":
		o.top = 0
	case "end", "G":
		o.top = last
	case ":":
		m.out = nil
		return m, m.openPalette()
	}
	return m, nil
}

func (m *model) outputView() []string {
	return append([]string{stTitle.Render(m.out.title), ""}, scrolled(m.out.lines, m.out.top)...)
}
