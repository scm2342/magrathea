package tui

// The guided onboarding in the TUI (plan 40 step b, ADR-0065): on a device that did not join, the TUI shows the
// questions of the engine in the agent (the mode "not joined") and sends the answers. The TUI runs as the user: it
// reads a join file of the user and sends its content (the agent never reads a file of the user).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// OnboardBackend is the agent socket for the guided onboarding (admin.OnboardSocket).
type OnboardBackend interface {
	Start(ctx context.Context, req *localv1.StartOnboardRequest) (string, error)
	Watch(ctx context.Context, session string, after uint64) (*localv1.WatchOnboardResponse, error)
	Answer(ctx context.Context, session string, question uint64, answer string) error
	Cancel(ctx context.Context, session string) error
}

// OnboardOptions configure the wizard.
type OnboardOptions struct {
	Name    string             // the default name of the device
	Browser bool               // open the links of the IdP in the browser of the user
	Open    func(string) error // opens a link (nil: none)
	// ReadFile reads a join file of the user (nil: os.ReadFile with a limit of 64 KiB).
	ReadFile func(string) ([]byte, error)
}

// RunOnboard runs the wizard until the device joined (the result) or the user stops it.
func RunOnboard(ctx context.Context, b OnboardBackend, o OnboardOptions) (*localv1.WatchOnboardResponse, error) {
	asciiMode = asciiFromEnv(os.Getenv)
	m := newOnboardModel(ctx, b, o)
	if _, err := tea.NewProgram(m, tea.WithContext(ctx)).Run(); err != nil {
		return nil, err
	}
	return m.outcome()
}

// outcome is the result of the wizard: the joined device, the error that stopped it, or "the join was stopped"
// after esc.
func (m *onboardModel) outcome() (*localv1.WatchOnboardResponse, error) {
	if m.result == nil {
		if !m.cancelled && m.err != "" {
			return nil, errors.New(m.err)
		}
		return nil, errors.New("the join was stopped")
	}
	if m.result.GetError() != "" {
		return m.result, errors.New(m.result.GetError())
	}
	return m.result, nil
}

type onboardModel struct {
	ctx       context.Context
	b         OnboardBackend
	o         OnboardOptions
	session   string
	seq       uint64
	q         *localv1.OnboardQuestion
	input     textinput.Model
	choice    int
	notices   []*localv1.OnboardNotice
	result    *localv1.WatchOnboardResponse
	err       string
	sent      uint64 // the question that was answered (wait for the next one)
	cancelled bool   // the user stopped the wizard (esc, ctrl+c)
	answered  bool   // a question was answered: esc asks before it stops the join (plan 67 B25, TUI-19)
	stopping  bool   // the first esc after an answer: a second esc stops the join
	w, h      int
}

type onboardStarted struct {
	session string
	err     error
}
type onboardWatched struct {
	r   *localv1.WatchOnboardResponse
	err error
}
type onboardAnswered struct{ err error }
type onboardCancelled struct{}

func newOnboardModel(ctx context.Context, b OnboardBackend, o OnboardOptions) *onboardModel {
	in := newInput()
	in.Prompt = "> "
	in.CharLimit = 64 << 10
	in.Focus()
	if o.ReadFile == nil {
		o.ReadFile = readJoinFile
	}
	return &onboardModel{ctx: ctx, b: b, o: o, input: in, w: 100, h: 30}
}

func (m *onboardModel) Init() tea.Cmd { return tea.Batch(m.start(), tea.RequestBackgroundColor) }

// start starts the onboarding in the agent.
func (m *onboardModel) start() tea.Cmd {
	b, ctx, o := m.b, m.ctx, m.o
	return func() tea.Msg {
		s, err := b.Start(ctx, &localv1.StartOnboardRequest{Name: o.Name, Browser: o.Browser})
		return onboardStarted{s, err}
	}
}

func (m *onboardModel) watch() tea.Cmd {
	b, ctx, s, after := m.b, m.ctx, m.session, m.seq
	return func() tea.Msg {
		r, err := b.Watch(ctx, s, after)
		return onboardWatched{r, err}
	}
}

func (m *onboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case onboardCancelled:
		return m, tea.Quit
	case onboardStarted:
		if msg.err != nil {
			m.err = errText(msg.err)
			return m, tea.Quit
		}
		m.session = msg.session
		return m, m.watch()
	case onboardWatched:
		if msg.err != nil {
			if m.ctx.Err() != nil {
				return m, tea.Quit
			}
			m.err = errText(msg.err)
			return m, tea.Tick(time.Second, func(time.Time) tea.Msg { return onboardWatched{} })
		}
		if msg.r == nil { // after an error: watch again
			return m, m.watch()
		}
		m.seq = msg.r.GetSeq()
		m.err = ""
		for _, n := range msg.r.GetNotices() {
			m.notices = append(m.notices, n)
			if n.GetUrl() != "" && n.GetCode() == "" && m.o.Browser && m.o.Open != nil {
				_ = m.o.Open(n.GetUrl())
			}
		}
		if msg.r.GetDone() {
			m.result, m.q = msg.r, nil
			return m, nil // the user reads the result and presses Enter
		}
		if q := msg.r.GetQuestion(); q != nil && q.GetId() != m.sent && (m.q == nil || q.GetId() != m.q.GetId()) {
			m.q = q
			m.input.SetValue("")
			m.input.Placeholder = q.GetDefault()
			m.choice = 0
			for i, c := range q.GetChoices() {
				if c.GetValue() == q.GetDefault() {
					m.choice = i
				}
			}
		}
		return m, m.watch()
	case onboardAnswered:
		if msg.err != nil {
			m.err = errText(msg.err)
			m.sent = 0
		}
		return m, nil
	case tea.KeyPressMsg:
		return m.key(msg)
	case tea.BackgroundColorMsg:
		setTheme(backgroundTheme(msg))
		m.input.SetStyles(textinput.DefaultStyles(darkBackground))
	case tea.PasteMsg: // for example a code or the path of the join file
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *onboardModel) key(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.cancelled { // the cancel call runs
		return m, nil
	}
	switch k.String() {
	case "ctrl+c", "esc":
		// Plan 67 B25 (TUI-19): after an answer, esc asks first; ctrl+c stops at once.
		if k.String() == "esc" && m.answered && m.result == nil && !m.stopping {
			m.stopping = true
			return m, nil
		}
		m.cancelled = true
		if m.session == "" || m.result != nil {
			return m, tea.Quit
		}
		// The cancel call runs outside the event loop (it can wait for the agent).
		b, ctx, s := m.b, m.ctx, m.session
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = b.Cancel(ctx, s)
			return onboardCancelled{}
		}
	}
	m.stopping = false
	if m.result != nil {
		if k.String() == "enter" || k.String() == "q" {
			return m, tea.Quit
		}
		return m, nil
	}
	q := m.q
	if q == nil || q.GetId() == m.sent {
		return m, nil
	}
	if len(q.GetChoices()) > 0 {
		switch k.String() {
		case "up", "k", "left":
			m.choice = (m.choice + len(q.GetChoices()) - 1) % len(q.GetChoices())
		case "down", "j", "right", "tab":
			m.choice = (m.choice + 1) % len(q.GetChoices())
		case "enter":
			return m, m.answer(q.GetChoices()[m.choice].GetValue())
		}
		return m, nil
	}
	if k.String() == "enter" {
		a := strings.TrimSpace(m.input.Value())
		if q.GetStep() == "input" && a != "" {
			// A join file of the user: the TUI reads it (the agent can not read the files of the user).
			if b, err := m.o.ReadFile(expandHome(a)); err == nil {
				a = strings.TrimSpace(string(b))
			} else if looksLikeFile(a) {
				m.err = fmt.Sprintf("the join file: %v", err)
				return m, nil
			}
		}
		return m, m.answer(a)
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(k)
	return m, cmd
}

func (m *onboardModel) answer(a string) tea.Cmd {
	m.sent, m.answered = m.q.GetId(), true
	b, ctx, s, id := m.b, m.ctx, m.session, m.q.GetId()
	return func() tea.Msg { return onboardAnswered{b.Answer(ctx, s, id, a)} }
}

// View is the screen in the alternate screen buffer.
func (m *onboardModel) View() tea.View {
	v := tea.NewView(screenText(m.view()))
	v.AltScreen = true
	return v
}

// view is the text of the screen. The lines wrap to the width; in a low terminal the older notices give way, so
// that the question, its choices and the error stay on the screen (plan 67 B25, TUI-19).
func (m *onboardModel) view() string {
	w := max(m.w-1, 20)
	para := func(text string, st func(...string) string) []string {
		var out []string
		for _, l := range strings.Split(text, "\n") {
			for _, p := range wrap(l, w) {
				if st != nil {
					p = st(p)
				}
				out = append(out, p)
			}
		}
		return out
	}
	head := []string{stTitle.Render(" Join a network ") + "  " + stDim.Render("Esc cancels"), ""}
	var notices [][]string
	for _, n := range m.notices {
		lines := para(n.GetText(), nil)
		if n.GetUrl() != "" {
			lines = append(lines, para("  "+n.GetUrl(), nil)...)
		}
		if n.GetCode() != "" {
			lines = append(lines, "  Code: "+stHeader.Render(n.GetCode()))
		}
		notices = append(notices, lines)
	}
	var bottom []string
	switch {
	case m.result != nil && m.result.GetError() != "":
		bottom = append(bottom, "")
		bottom = append(bottom, para("The join stopped: "+m.result.GetError(), stErr.Render)...)
		bottom = append(bottom, "", stDim.Render("Enter: close"))
	case m.result != nil:
		done := "Done."
		if r := m.result; r.GetName() != "" {
			done += fmt.Sprintf(" Joined as %s (state %s).", r.GetName(), r.GetState())
		}
		bottom = append(bottom, "")
		bottom = append(bottom, para(done, stOK.Render)...)
		if m.result.GetState() == "pending" {
			bottom = append(bottom, para("An admin must approve the device.", nil)...)
		}
		bottom = append(bottom, stDim.Render("Enter: continue"))
	case m.q != nil && m.q.GetId() != m.sent:
		bottom = append(bottom, "")
		for _, d := range m.q.GetDetail() {
			bottom = append(bottom, para(d, nil)...)
		}
		bottom = append(bottom, para(m.q.GetText(), stHeader.Render)...)
		if cs := m.q.GetChoices(); len(cs) > 0 {
			for i, c := range cs {
				mark := "  "
				if i == m.choice {
					mark = "▸ "
				}
				bottom = append(bottom, para(mark+c.GetLabel(), nil)...)
			}
			bottom = append(bottom, stDim.Render("↑/↓ select, Enter confirms"))
		} else {
			m.input.SetWidth(max(w-3, 10))
			bottom = append(bottom, m.input.View())
		}
	default:
		bottom = append(bottom, "", stDim.Render("…"))
	}
	if m.err != "" {
		bottom = append(bottom, "")
		bottom = append(bottom, para(m.err, stErr.Render)...)
	}
	if m.stopping {
		bottom = append(bottom, "")
		bottom = append(bottom, para("Stop the join? The steps that you did are lost. esc again: stop the join · "+
			"another key: continue", stWarn.Render)...)
	}
	// The newest notices that fit; a line tells the number of the hidden ones.
	room, all := m.h-len(head)-len(bottom), 0
	for _, n := range notices {
		all += len(n)
	}
	var shown []string
	hidden := 0
	if all > room {
		room-- // the line of the hidden notices
	}
	for i := len(notices) - 1; i >= 0; i-- {
		if len(shown)+len(notices[i]) > room {
			hidden = i + 1
			break
		}
		shown = append(append([]string{}, notices[i]...), shown...)
	}
	if hidden > 0 {
		shown = append([]string{stDim.Render("(" + plural(hidden, "earlier notice", "earlier notices") + ")")}, shown...)
	}
	out := append(append(head, shown...), bottom...)
	if len(out) > m.h { // a very low terminal: the end (the question) stays
		out = out[len(out)-max(m.h, 1):]
	}
	return strings.Join(out, "\n")
}

// readJoinFile reads a join file of at most 64 KiB.
func readJoinFile(name string) ([]byte, error) {
	st, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return nil, errors.New("not a join file")
	}
	return os.ReadFile(name)
}

func looksLikeFile(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "~") ||
		strings.HasSuffix(s, ".mgjoin")
}

func expandHome(s string) string {
	if strings.HasPrefix(s, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return h + s[1:]
		}
	}
	return s
}
