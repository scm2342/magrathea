package tui

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/textinput"
	"charm.land/lipgloss/v2"
)

// The styles of the design option A (refined tabs): a header bar, a tab bar with counters, one table style, risk
// badges, preview boxes and key chips. Each color also has a text or a sign, so that the screen is clear without
// colors (NO_COLOR, or a terminal without colors: Bubble Tea then writes no colors).
var (
	colTeal  = adaptive{lipgloss.Color("#0F766E"), lipgloss.Color("#5EEAD4")}
	colSand  = adaptive{lipgloss.Color("#A16207"), lipgloss.Color("#FDE68A")}
	colCoral = adaptive{lipgloss.Color("#B91C1C"), lipgloss.Color("#FCA5A5")}
	colDim   = adaptive{lipgloss.Color("#6B7280"), lipgloss.Color("#9CA3AF")}
	colBar   = adaptive{lipgloss.Color("#E5E7EB"), lipgloss.Color("#1F2937")} // the header bar and the key chips
	colCur   = adaptive{lipgloss.Color("#CCFBF1"), lipgloss.Color("#134E4A")} // the cursor row
	colOnBg  = adaptive{lipgloss.Color("#FFFFFF"), lipgloss.Color("#111827")} // the text on a badge

	stTitle   = lipgloss.NewStyle().Bold(true)
	stTab     = lipgloss.NewStyle().Padding(0, 1)
	stTabOn   = stTab.Bold(true).Underline(true).Foreground(colTeal)
	stDim     = lipgloss.NewStyle().Foreground(colDim)
	stErr     = lipgloss.NewStyle().Foreground(colCoral)
	stBadge   = lipgloss.NewStyle().Bold(true).Foreground(colSand)
	stHeader  = lipgloss.NewStyle().Bold(true)
	stSection = lipgloss.NewStyle().Bold(true).Foreground(colTeal)
	stCursor  = lipgloss.NewStyle().Bold(true).Background(colCur)
	stWarn    = lipgloss.NewStyle().Foreground(colSand)
	stOK      = lipgloss.NewStyle().Foreground(colTeal)
	stBar     = lipgloss.NewStyle().Background(colBar)
	stKey     = lipgloss.NewStyle().Bold(true).Foreground(colTeal).Background(colBar)

	riskStyle = map[string]lipgloss.Style{
		"low":      lipgloss.NewStyle().Foreground(colOnBg).Background(colDim),
		"medium":   lipgloss.NewStyle().Foreground(colOnBg).Background(colTeal),
		"high":     lipgloss.NewStyle().Foreground(colOnBg).Background(colSand).Bold(true),
		"critical": lipgloss.NewStyle().Foreground(colOnBg).Background(colCoral).Bold(true),
	}
	riskSign = map[string]string{"low": "·", "medium": "●", "high": "▲", "critical": "◆"}
)

// darkBackground tells if the terminal has a dark background. The program asks the terminal at the start
// (tea.RequestBackgroundColor) and sets it; until the answer, and without an answer, the colors are for a dark
// background.
var darkBackground = true

// adaptive is a color for a light and for a dark background. The choice is made when a style writes the color, so
// that the styles above can stay variables of the package.
type adaptive struct{ light, dark color.Color }

func (c adaptive) RGBA() (r, g, b, a uint32) {
	if darkBackground {
		return c.dark.RGBA()
	}
	return c.light.RGBA()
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
