package tui

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The styles of the design option A (refined tabs): a header bar, a tab bar with counters, one table style, risk
// badges, preview boxes and key chips. Each color also has a text or a sign, so that the screen is clear without
// colors (NO_COLOR, or a terminal without colors: Bubble Tea then writes no colors). setTheme sets them for the
// background of the terminal.
var (
	stTitle   = lipgloss.NewStyle().Bold(true)
	stTab     = lipgloss.NewStyle().Padding(0, 1)
	stHeader  = lipgloss.NewStyle().Bold(true)
	stTabOn   lipgloss.Style
	stDim     lipgloss.Style
	stErr     lipgloss.Style
	stBadge   lipgloss.Style
	stSection lipgloss.Style
	stCursor  lipgloss.Style
	stWarn    lipgloss.Style
	stOK      lipgloss.Style
	stBar     lipgloss.Style
	stKey     lipgloss.Style
	riskStyle map[string]lipgloss.Style

	riskSign = map[string]string{"low": "·", "medium": "●", "high": "▲", "critical": "◆"}
)

// theme is the background of the terminal: not known yet (the program asks the terminal at the start with
// tea.RequestBackgroundColor; some terminals never answer, for example through screen), dark or light.
type theme int

const (
	themeUnknown theme = iota
	themeDark
	themeLight
)

// darkBackground tells if the terminal has a dark background (the styles of the text inputs).
var darkBackground = true

func init() { setTheme(themeUnknown) }

// setTheme sets the styles for the background. Until the terminal tells its background, the styles use the ANSI
// base colors (the terminal maps them to its own palette, which fits its background), the reverse attribute for the
// cursor and the badges, and no background for the bars (plan 67 B25, TUI-20): the text is clear on a dark and on a
// light background.
func setTheme(t theme) {
	darkBackground = t != themeLight
	var teal, sand, coral, dim, bar, cur, onBg color.Color
	switch t {
	case themeDark:
		teal, sand, coral, dim = lipgloss.Color("#5EEAD4"), lipgloss.Color("#FDE68A"), lipgloss.Color("#FCA5A5"),
			lipgloss.Color("#9CA3AF")
		bar, cur, onBg = lipgloss.Color("#1F2937"), lipgloss.Color("#134E4A"), lipgloss.Color("#111827")
	case themeLight:
		teal, sand, coral, dim = lipgloss.Color("#0F766E"), lipgloss.Color("#A16207"), lipgloss.Color("#B91C1C"),
			lipgloss.Color("#6B7280")
		bar, cur, onBg = lipgloss.Color("#E5E7EB"), lipgloss.Color("#CCFBF1"), lipgloss.Color("#FFFFFF")
	default:
		teal, sand, coral, dim = lipgloss.Cyan, lipgloss.Yellow, lipgloss.BrightRed, lipgloss.BrightBlack
	}
	stTabOn = stTab.Bold(true).Underline(true).Foreground(teal)
	stDim = lipgloss.NewStyle().Foreground(dim)
	stErr = lipgloss.NewStyle().Foreground(coral)
	stBadge = lipgloss.NewStyle().Bold(true).Foreground(sand)
	stSection = lipgloss.NewStyle().Bold(true).Foreground(teal)
	stWarn = lipgloss.NewStyle().Foreground(sand)
	stOK = lipgloss.NewStyle().Foreground(teal)
	badge := func(c color.Color) lipgloss.Style {
		if onBg == nil {
			return lipgloss.NewStyle().Foreground(c).Reverse(true)
		}
		return lipgloss.NewStyle().Foreground(onBg).Background(c)
	}
	riskStyle = map[string]lipgloss.Style{
		"low":      badge(dim),
		"medium":   badge(teal),
		"high":     badge(sand).Bold(true),
		"critical": badge(coral).Bold(true),
	}
	if bar == nil {
		stCursor = lipgloss.NewStyle().Bold(true).Reverse(true)
		stBar = lipgloss.NewStyle()
		stKey = lipgloss.NewStyle().Bold(true).Foreground(teal)
		return
	}
	stCursor = lipgloss.NewStyle().Bold(true).Background(cur)
	stBar = lipgloss.NewStyle().Background(bar)
	stKey = lipgloss.NewStyle().Bold(true).Foreground(teal).Background(bar)
}

// asciiMode replaces the signs and the frames with ASCII characters of the same width (plan 67 B25, TUI-20): the
// font of a console (for example the Linux console of a server node) does not have all of them. The QR code stays.
var asciiMode bool

// asciiFromEnv: MAGRATHEA_TUI_ASCII=1 turns the ASCII mode on, 0 off; else it is on in the Linux console
// (TERM=linux).
func asciiFromEnv(getenv func(string) string) bool {
	switch getenv("MAGRATHEA_TUI_ASCII") {
	case "1":
		return true
	case "0":
		return false
	}
	return getenv("TERM") == "linux"
}

// asciiSigns maps each sign of the TUI to one ASCII character, so that the columns stay.
var asciiSigns = strings.NewReplacer("·", ".", "…", ".", "│", "|", "●", "*", "─", "-", "━", "=", "╌", "-", "✗", "x",
	"✓", "v", "↑", "^", "↓", "v", "◆", "#", "›", ">", "▲", "^", "○", "o", "▸", ">", "┌", "+", "┐", "+", "└", "+",
	"┘", "+", "•", "*", "×", "x", "→", ">", "←", "<")

// screenText is the text of the screen in the ASCII mode, else unchanged.
func screenText(s string) string {
	if !asciiMode {
		return s
	}
	return asciiSigns.Replace(s)
}

// backgroundTheme is the theme of the answer of the terminal.
func backgroundTheme(msg tea.BackgroundColorMsg) theme {
	if msg.IsDark() {
		return themeDark
	}
	return themeLight
}

// newInput is a text input with the styles of the background of the terminal.
func newInput() textinput.Model {
	t := textinput.New()
	t.SetStyles(textinput.DefaultStyles(darkBackground))
	return t
}

// riskText is the text of a risk badge: a sign and the name, for example "▲ HIGH".
func riskText(name string) string {
	sign, ok := riskSign[name]
	if !ok {
		sign = "?"
	}
	return sign + " " + strings.ToUpper(name)
}

// riskBadge is the risk class with its sign and a background color.
func riskBadge(name string) string {
	if st, ok := riskStyle[name]; ok {
		return st.Render(riskText(name))
	}
	return stHeader.Render(riskText(name))
}

// riskNeeds tells what an approval of the risk class needs (refer to doc/concepts.md: step-up and four-eyes).
func riskNeeds(name string) string {
	switch name {
	case "low":
		return "needs: no step-up"
	case "medium":
		return "needs: step-up"
	case "high", "critical":
		return "needs: step-up + a second owner or admin (four-eyes, when there are two or more)"
	}
	return ""
}

// stateStyle is the color of a state cell: the states that need an action are sand, the good states teal, the
// states at an end dim.
func stateStyle(state string) *lipgloss.Style {
	first, _, _ := strings.Cut(state, ",")
	switch first {
	case "pending", "quarantined", "restricted":
		return &stWarn
	case "active", "online":
		return &stOK
	case "revoked", "suspended", "disabled", "removed":
		return &stDim
	}
	return nil
}

// chip is a key and what it does, for the footer.
type chip struct{ key, label string }

// chips renders the key chips in one line of the width. A chip that does not fit is not shown (not cut). The chips
// of keep are always at the end (for example "? help" and "q quit"): the chips of cs that do not fit before them
// are dropped.
func chips(cs []chip, w int, keep ...chip) string {
	width := func(c chip) int { return lipgloss.Width(c.key + " " + c.label) }
	reserved := 0
	for i, c := range keep {
		if i > 0 {
			reserved += 3
		}
		reserved += width(c)
	}
	var shown []chip
	n := 0
	for _, c := range cs {
		sep := 0
		if len(shown) > 0 {
			sep = 3
		}
		after := 0
		if len(keep) > 0 {
			after = 3 + reserved
		}
		if n+sep+width(c)+after > w {
			break
		}
		shown = append(shown, c)
		n += sep + width(c)
	}
	shown = append(shown, keep...)
	var b strings.Builder
	n = 0
	for i, c := range shown {
		sep := 0
		if i > 0 {
			sep = 3
		}
		if n+sep+width(c) > w {
			break
		}
		if i > 0 {
			b.WriteString("   ")
		}
		b.WriteString(stKey.Render(c.key) + " " + stDim.Render(c.label))
		n += sep + width(c)
	}
	return b.String()
}

// chipText is the plain text of chips (for a line in the body).
func chipText(cs []chip) string {
	var parts []string
	for _, c := range cs {
		parts = append(parts, c.key+" "+c.label)
	}
	return strings.Join(parts, "   ")
}

// cut shortens a plain text to the width w, with "…" at the end.
func cut(s string, w int) string {
	if lipgloss.Width(s) <= w {
		return s
	}
	if w <= 1 {
		return ""
	}
	r := []rune(s)
	for len(r) > 0 && lipgloss.Width(string(r))+1 > w {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

// padTo fills a (styled) line with spaces to the width, or cuts it.
func padTo(s string, w int) string {
	s = truncate(s, w)
	return s + strings.Repeat(" ", max(w-lipgloss.Width(s), 0))
}

// box draws a frame with a title around the lines, with the width w (the frame included).
func box(title string, lines []string, w int) []string {
	w = max(w, 12)
	inner := w - 4
	title = truncate(title, inner-2)
	top := "┌─ " + title + " " + strings.Repeat("─", max(w-lipgloss.Width(title)-5, 0)) + "┐"
	out := []string{stDim.Render(top)}
	for _, l := range lines {
		out = append(out, stDim.Render("│")+" "+padTo(l, inner)+" "+stDim.Render("│"))
	}
	return append(out, stDim.Render("└"+strings.Repeat("─", w-2)+"┘"))
}

// section is the title of a section of the review or of a view, in capitals.
func section(name string, more ...string) string {
	s := stSection.Render(name)
	if len(more) > 0 {
		s += "  " + strings.Join(more, " ")
	}
	return s
}

// wrap breaks a plain text into lines of at most w columns (at spaces where possible). Nothing is cut: the review
// shows each character (ADR-0002).
func wrap(s string, w int) []string {
	w = max(w, 10)
	var out []string
	for lipgloss.Width(s) > w {
		r := []rune(s)
		cut := w
		if i := strings.LastIndex(string(r[:w]), " "); i > w/2 {
			cut = len([]rune(string(r[:w])[:i]))
		}
		out = append(out, string(r[:cut]))
		s = strings.TrimLeft(string(r[cut:]), " ")
	}
	return append(out, s)
}

// wrapWords puts the words into lines of at most w columns, separated by two spaces.
func wrapWords(words []string, w int) []string {
	var out []string
	line := ""
	for _, word := range words {
		switch {
		case line == "":
			line = word
		case lipgloss.Width(line)+2+lipgloss.Width(word) > w:
			out = append(out, line)
			line = word
		default:
			line += "  " + word
		}
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}
