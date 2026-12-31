package userdocs

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// The rules of plan 76 that a program can check. Each limit is a hard limit: a page that breaks it fails the test.
const (
	maxLineLength    = 120 // AGENTS.md: prose lines (tables, code blocks and diagrams can be longer)
	maxPageLines     = 700 // S9: a longer page is a candidate for a split
	maxSentenceWords = 45  // W1: ASD-STE100 says 20 (procedural) and 25 (descriptive); this catches the worst ones
)

var (
	inlineCode   = regexp.MustCompile("`[^`]*`")
	mdLinkTarget = regexp.MustCompile(`\]\([^)]*\)`)
	weWord       = regexp.MustCompile(`\b(we|We|our|Our|us)\b`)
	historyWords = regexp.MustCompile(`(?i)\b(from release|since release|since version|new in (release|version)|coming soon|in a (later|future) release|is planned|are planned)\b`)
	vagueLink    = regexp.MustCompile(`(?i)\[(here|click here|this page|this link|link)\]\(`)
	shellPrompt  = regexp.MustCompile(`^\s*\$ \S`)
	olderVersion = regexp.MustCompile(`(?i)(update|upgrade) from release`) // permitted: the reader compares versions
	sentenceEnd  = regexp.MustCompile(`[.!?:;][*_)"]*(\s|$)`)
)

// prose gives the lines of a page outside of fenced blocks, with the line number; tables are marked.
type line struct {
	n           int
	text, fence string // fence: the info string of the block of the line ("" outside a block)
	table       bool
}

func lines(text string) []line {
	var out []line
	fence, in := "", false
	for i, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "```") {
			if !in {
				in, fence = true, strings.TrimPrefix(t, "```")
			} else {
				in, fence = false, ""
			}
			continue
		}
		out = append(out, line{n: i + 1, text: l, fence: map[bool]string{true: fence + " ", false: ""}[in],
			table: !in && strings.HasPrefix(t, "|")})
	}
	return out
}

// styleProblems checks one page.
func styleProblems(page, text string) []string {
	var out []string
	ls := lines(text)
	if n := strings.Count(text, "\n"); n > maxPageLines {
		out = append(out, fmt.Sprintf("%s: %d lines, more than %d (S9: split the page by task or audience)", page, n,
			maxPageLines))
	}
	var para []line
	flush := func() {
		if len(para) == 0 {
			return
		}
		var b strings.Builder
		for _, l := range para {
			b.WriteString(l.text + " ")
		}
		s := mdLinkTarget.ReplaceAllString(inlineCode.ReplaceAllString(b.String(), "code"), "]")
		start := 0
		for _, m := range sentenceEnd.FindAllStringIndex(s+" ", -1) {
			if w := len(strings.Fields(s[start:m[0]])); w > maxSentenceWords {
				out = append(out, fmt.Sprintf("%s:%d: a sentence of %d words, more than %d (W1): %.60q…", page,
					para[0].n, w, maxSentenceWords, strings.TrimSpace(s[start:m[0]])))
			}
			start = m[1]
		}
		para = nil
	}
	for _, l := range ls {
		if l.fence != "" {
			flush()
			f := strings.Fields(l.fence + "x")[0]
			if (f == "sh" || f == "bash" || f == "shell" || f == "powershell") && shellPrompt.MatchString(l.text) {
				out = append(out, fmt.Sprintf("%s:%d: a prompt in a command block (E2): put the output into its own "+
					"block", page, l.n))
			}
			continue
		}
		t := strings.TrimSpace(l.text)
		if l.table || t == "" || strings.HasPrefix(t, "#") {
			flush()
		}
		if strings.HasPrefix(t, "<") {
			continue // HTML of the header of README.md
		}
		if !l.table && len([]rune(l.text)) > maxLineLength {
			out = append(out, fmt.Sprintf("%s:%d: %d characters, more than %d", page, l.n, len([]rune(l.text)),
				maxLineLength))
		}
		plain := inlineCode.ReplaceAllString(l.text, "")
		quote := strings.HasPrefix(t, ">") // a model text that the reader copies (for example an announcement)
		if weWord.MatchString(plain) && !quote {
			out = append(out, fmt.Sprintf("%s:%d: %q: write \"you\" or the role (W3)", page, l.n,
				weWord.FindString(plain)))
		}
		if m := historyWords.FindString(plain); m != "" && !olderVersion.MatchString(plain) {
			out = append(out, fmt.Sprintf("%s:%d: %q: no history and no future in doc/ (W7)", page, l.n, m))
		}
		if m := vagueLink.FindString(plain); m != "" {
			out = append(out, fmt.Sprintf("%s:%d: the link text %q does not name the target (W5)", page, l.n, m))
		}
		if !l.table && t != "" && !strings.HasPrefix(t, "#") {
			if strings.HasPrefix(t, "- ") || regexp.MustCompile(`^\d+\. `).MatchString(t) {
				flush()
			}
			para = append(para, l)
		}
	}
	flush()
	return out
}

// TestStyleRules: the rules of plan 76 that a program can check (W1, W3, W5, W7, E2, S9 and the line length).
func TestStyleRules(t *testing.T) {
	pages, err := Pages()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		b, err := fs.ReadFile(FS, p.Path)
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range styleProblems(p.Path, string(b)) {
			t.Error(problem)
		}
	}
}

// TestStyleRulesFindProblems: each check finds its problem.
func TestStyleRulesFindProblems(t *testing.T) {
	for name, text := range map[string]string{
		"line":     "# P\n\n" + strings.Repeat("word ", 30) + "\n",
		"we":       "# P\n\nThen we restart the node.\n",
		"history":  "# P\n\nThis works from release 0.40.\n",
		"bold":     "# P\n\n**" + strings.Repeat("word ", 50) + "end.**\n",
		"link":     "# P\n\nRead [here](a.md).\n",
		"prompt":   "# P\n\n```sh\n$ magrathea status\n```\n",
		"sentence": "# P\n\n" + strings.Repeat("word ", 50) + "end.\n",
		"size":     "# P\n" + strings.Repeat("\n", maxPageLines+1),
	} {
		if len(styleProblems(name+".md", text)) == 0 {
			t.Errorf("%s: no problem found", name)
		}
	}
	good := "# P\n\nRun the command. The output is:\n\n```sh\nmagrathea status   # we keep code as it is\n```\n\n" +
		"> Our web sites use our own CA.\n\nThe update from release 0.23.0 or older: update the edge first.\n\n" +
		"**Short.** Short again.\n\n| a table can be long | " + strings.Repeat("x", 130) + " |\n\nRefer to [Devices](a.md).\n"
	if p := styleProblems("good.md", good); len(p) != 0 {
		t.Errorf("good page: %v", p)
	}
}
