package userdocs

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// The format rules of the diagrams in doc/ (AGENTS.md, "User documentation"): the Nix check doc-diagrams renders each
// block; this test checks the rules that the renderer accepts.

// mermaidTypes are the permitted diagram types (the first word of a block).
var mermaidTypes = map[string]bool{"flowchart": true, "sequenceDiagram": true, "stateDiagram-v2": true}

// mermaidForbidden are the forbidden statements at the start of a line: colors, links, the configuration and box.
var mermaidForbidden = regexp.MustCompile(`^(style|classDef|class|linkStyle|click|box)(\s|$)|^%%\{`)

// mermaidForbiddenText is forbidden at any place of a line: links, icons and images.
var mermaidForbiddenText = []string{"href", "fa:", "fab:", "<img", "](", "http://", "https://", ":::"}

// mermaidTag is a word in angle brackets: Mermaid takes it as an HTML tag and does not show it (S-664, for example
// "export <file>"). Only <br/> is permitted.
var mermaidTag = regexp.MustCompile(`<(/?[A-Za-z][^<>]*)>`)

// mermaidMaxParticipants is the limit "at most approximately 7 parts" for a sequence diagram.
const mermaidMaxParticipants = 8

// mermaidProblems returns the problems of the Mermaid blocks of one page, each with the page and the line.
func mermaidProblems(page, text string) []string {
	var out []string
	lines := strings.Split(text, "\n")
	in, start, first, participants := false, 0, "", 0
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if !in {
			if info, ok := strings.CutPrefix(t, "```"); ok && strings.TrimSpace(info) == "mermaid" {
				in, start, first, participants = true, i+1, "", 0
			} else if strings.HasPrefix(t, "~~~") && strings.Contains(t, "mermaid") {
				out = append(out, fmt.Sprintf("%s:%d: a Mermaid block needs the fence ```mermaid", page, i+1))
			}
			continue
		}
		if strings.HasPrefix(t, "```") {
			if t != "```" {
				out = append(out, fmt.Sprintf("%s:%d: the Mermaid block of line %d is not closed", page, i+1, start))
			} else if first == "" {
				out = append(out, fmt.Sprintf("%s:%d: an empty Mermaid block", page, start))
			}
			in = false
			continue
		}
		if t == "" || strings.HasPrefix(t, "%%") && !strings.HasPrefix(t, "%%{") {
			continue
		}
		if first == "" {
			first = strings.Fields(t)[0]
			if !mermaidTypes[first] {
				out = append(out, fmt.Sprintf("%s:%d: the type %q is not flowchart, sequenceDiagram or stateDiagram-v2",
					page, i+1, first))
			}
			continue
		}
		if mermaidForbidden.MatchString(t) {
			out = append(out, fmt.Sprintf("%s:%d: forbidden in a diagram (colors, links, box): %q", page, i+1, t))
		}
		for _, f := range mermaidForbiddenText {
			if strings.Contains(t, f) {
				out = append(out, fmt.Sprintf("%s:%d: forbidden in a diagram (a link or an icon): %q", page, i+1, f))
			}
		}
		for _, m := range mermaidTag.FindAllStringSubmatch(t, -1) {
			if m[1] != "br/" && m[1] != "br" {
				out = append(out, fmt.Sprintf("%s:%d: Mermaid does not show %q (an HTML tag): write the word without < >",
					page, i+1, m[0]))
			}
		}
		if first == "sequenceDiagram" && strings.Contains(t, ";") {
			out = append(out, fmt.Sprintf("%s:%d: a semicolon ends the statement in a sequence diagram: %q", page, i+1, t))
		}
		if first == "sequenceDiagram" && (strings.HasPrefix(t, "participant ") || strings.HasPrefix(t, "actor ")) {
			if participants++; participants == mermaidMaxParticipants+1 {
				out = append(out, fmt.Sprintf("%s:%d: more than %d participants: make two diagrams", page, i+1,
					mermaidMaxParticipants))
			}
		}
	}
	if in {
		out = append(out, fmt.Sprintf("%s:%d: the Mermaid block is not closed", page, start))
	}
	return out
}

// TestMermaidRules: each Mermaid block of the documentation obeys the format rules.
func TestMermaidRules(t *testing.T) {
	blocks := 0
	err := fs.WalkDir(FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		b, err := fs.ReadFile(FS, p)
		if err != nil {
			return err
		}
		blocks += strings.Count(string(b), "```mermaid")
		for _, e := range mermaidProblems(p, string(b)) {
			t.Error(e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d Mermaid blocks", blocks)
}

// TestMermaidRulesFindBadBlocks: the rule test finds each type of bad block (else it passes for ever).
func TestMermaidRulesFindBadBlocks(t *testing.T) {
	good := "text\n\n```mermaid\nflowchart LR\n    A[\"a\"] --> B[\"b\"]\n```\n\n```mermaid\nsequenceDiagram\n" +
		"    participant A as A\n    A->>A: x\n```\n\n```mermaid\nstateDiagram-v2\n    [*] --> s\n```\n"
	if p := mermaidProblems("good.md", good); len(p) != 0 {
		t.Fatalf("good blocks: %v", p)
	}
	for name, bad := range map[string]string{
		"type":       "```mermaid\npie\n    \"a\": 1\n```\n",
		"graph":      "```mermaid\ngraph LR\n    A --> B\n```\n",
		"style":      "```mermaid\nflowchart LR\n    A --> B\n    style A fill:#f00\n```\n",
		"classDef":   "```mermaid\nflowchart LR\n    classDef red fill:#f00\n```\n",
		"class":      "```mermaid\nflowchart LR\n    A --> B\n    class A red\n```\n",
		"linkStyle":  "```mermaid\nflowchart LR\n    A --> B\n    linkStyle 0 stroke:#f00\n```\n",
		"click":      "```mermaid\nflowchart LR\n    A --> B\n    click A callback\n```\n",
		"init":       "```mermaid\nflowchart LR\n    %%{init: {\"theme\": \"dark\"}}%%\n    A --> B\n```\n",
		"href":       "```mermaid\nflowchart LR\n    A[\"<a href='x'>a</a>\"] --> B\n```\n",
		"icon":       "```mermaid\nflowchart LR\n    A[\"fa:fa-lock a\"] --> B\n```\n",
		"link":       "```mermaid\nflowchart LR\n    A[\"[a](b.md)\"] --> B\n```\n",
		"box":        "```mermaid\nsequenceDiagram\n    box Pod\n    participant A\n    end\n```\n",
		"unclosed":   "```mermaid\nflowchart LR\n    A --> B\n",
		"next fence": "```mermaid\nflowchart LR\n    A --> B\n```sh\nls\n```\n",
		"empty":      "```mermaid\n```\n",
		"tag":        "```mermaid\nsequenceDiagram\n    A->>B: magrathea debug capture export <file>\n```\n",
		"semicolon":  "```mermaid\nsequenceDiagram\n    A->>A: check; the next number N\n```\n",
		"participants": "```mermaid\nsequenceDiagram\n" + strings.Repeat("    participant P\n", mermaidMaxParticipants+1) +
			"```\n",
	} {
		p := mermaidProblems("bad.md", "# Bad\n\n"+bad)
		if len(p) == 0 {
			t.Errorf("%s: no problem found", name)
			continue
		}
		if !strings.HasPrefix(p[0], "bad.md:") {
			t.Errorf("%s: no page and line: %v", name, p)
		}
	}
}
