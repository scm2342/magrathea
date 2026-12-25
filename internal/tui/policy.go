package tui

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// policyEdit is an edit of the policy in $EDITOR (plans/20): a temporary file in the cache directory of the user
// (mode 0600), the editor, then the review. After a syntax error or a rejection, the user can edit again.
type policyEdit struct {
	path string
	old  string // the text before the edit
	err  string // the error of the last review
}

type editorDoneMsg struct{ err error }

// editor returns the command line of the editor: $VISUAL, else $EDITOR, else vi.
func editor() []string {
	for _, v := range []string{"VISUAL", "EDITOR"} {
		if f := strings.Fields(os.Getenv(v)); len(f) > 0 {
			return f
		}
	}
	return []string{"vi"}
}

// runEditor gives the terminal to the editor (Options.RunEditor replaces it in tests).
func runEditor(path string) tea.Cmd {
	e := editor()
	c := exec.Command(e[0], append(e[1:], path)...)
	return tea.ExecProcess(c, func(err error) tea.Msg { return editorDoneMsg{err} })
}

// startPolicyEdit writes the current policy to a new temporary file and starts the editor. After a cancelled edit,
// it continues that edit (plan 67 B12, TUI-07).
func (m *model) startPolicyEdit() tea.Cmd {
	if m.readOnly() {
		return nil
	}
	p := m.data.policy
	if p == nil {
		return nil
	}
	if k := m.keptPolicy; k != "" {
		m.keptPolicy = ""
		if _, err := os.Stat(k); err == nil {
			m.pol = &policyEdit{path: k, old: p.GetText()}
			return m.edit()
		}
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	dir = filepath.Join(dir, "magrathea")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		m.errLine = "policy edit: " + errText(err)
		return nil
	}
	f, err := os.CreateTemp(dir, "policy-*.mgpolicy") // mode 0600
	if err != nil {
		m.errLine = "policy edit: " + errText(err)
		return nil
	}
	_, werr := f.WriteString(p.GetText())
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(f.Name())
		m.errLine = "policy edit: " + errText(werr)
		return nil
	}
	m.pol = &policyEdit{path: f.Name(), old: p.GetText()}
	return m.edit()
}

func (m *model) edit() tea.Cmd {
	m.pol.err = ""
	run := m.o.RunEditor
	if run == nil {
		run = runEditor
	}
	return run(m.pol.path)
}

func (m *model) editorDone(msg editorDoneMsg) (tea.Model, tea.Cmd) {
	pe := m.pol
	if pe == nil {
		return m, nil
	}
	if msg.err != nil {
		var exit *exec.ExitError
		if errors.As(msg.err, &exit) {
			pe.err = "the editor stopped with an error: " + errText(msg.err)
		} else {
			pe.err = "editor " + strings.Join(editor(), " ") + ": " + errText(msg.err)
		}
		return m, nil
	}
	b, err := os.ReadFile(pe.path)
	if err != nil {
		pe.err = errText(err)
		return m, nil
	}
	if string(b) == pe.old {
		m.endPolicyEdit()
		m.notice = "The policy did not change."
		return m, nil
	}
	return m, m.change("policy", "Set the policy", "", admin.Op(&raftv1.SetPolicy{Text: string(b)}))
}

// endPolicyEdit removes the temporary file.
func (m *model) endPolicyEdit() {
	if m.pol != nil {
		os.Remove(m.pol.path)
		m.pol = nil
	}
}

// keepPolicyEdit ends the policy edit without a change, but keeps its file: the next e continues it (plan 67 B12,
// TUI-07).
func (m *model) keepPolicyEdit() {
	m.keptPolicy, m.pol = m.pol.path, nil
	m.notice = "Cancelled; nothing changed. Your edit stays in " + m.keptPolicy + " (e in Policy edits it again)."
}

func (m *model) updatePolicyError(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "e", "enter":
		return m, m.edit()
	case "esc", "n", "q":
		m.keepPolicyEdit()
	}
	return m, nil
}

func (m *model) policyErrorView() []string {
	out := []string{stTitle.Render("Set the policy"), "", stErr.Render("The policy was not accepted:")}
	for _, l := range strings.Split(m.pol.err, "\n") {
		out = append(out, "  "+l)
	}
	return append(out, "", stHeader.Render("e edit again · esc cancel (the file of your edit stays)"))
}
