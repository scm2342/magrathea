package gui

import (
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// section is the part of body from the first occurrence of start to the next occurrence of end ("" when start is
// not in body).
func section(body, start, end string) string {
	i := strings.Index(body, start)
	if i < 0 {
		return ""
	}
	s := body[i:]
	if j := strings.Index(s, end); j >= 0 {
		s = s[:j]
	}
	return s
}

// TestPhoneTables (GUI review 0.54, group C, R1 H1): the tables with buttons or many columns have the class list, so
// that each row is a card on a phone: the pending work of the dashboard, the tunnels and the debug queries of this
// device.
func TestPhoneTables(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/dashboard", nil, nil).Body.String()
	if s := section(b, `id="h-work"`, "</section>"); !strings.Contains(s, `<table class="list">`) {
		t.Errorf("pending work without the class list:\n%s", s)
	}
	b = e.req("GET", "/device", nil, nil).Body.String()
	if s := section(b, `id="h-nebula"`, "</section>"); !strings.Contains(s, `<table class="list">`) {
		t.Errorf("the tunnels without the class list:\n%s", s)
	}
	if s := section(b, `id="h-debug"`, "</section>"); !strings.Contains(s, `<table class="list"><thead><tr><th scope="col">Time`) {
		t.Errorf("the debug queries without the class list:\n%s", s)
	}
}

// TestApproveRejectRow (GUI review 0.54, group G, R3 L7): Approve and Reject of a proposal are in one row of buttons.
func TestApproveRejectRow(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/changes", nil, nil).Body.String()
	if !regexp.MustCompile(`<div class="buttons">\s*<form method="post" action="/changes/chg_1/approve">.*?</form>\s*` +
		`<form method="post" action="/changes/chg_1/reject">`).MatchString(b) {
		t.Errorf("Approve and Reject are not in one row:\n%s", section(b, "<h1>", "</table>"))
	}
}

// TestLabelWithCode (GUI review 0.54, group C, R4 M11): the text of a label with <code> is one grid item (a span),
// else the grid of the label puts each part of the text on its own line.
func TestLabelWithCode(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/advanced", nil, nil).Body.String()
	if !strings.Contains(b, `<label><span>The request of the new node (MGN1:…, from <code>magrathea server prepare-join</code>)</span>`) {
		t.Errorf("the label of the request has no span:\n%s", section(b, "Add a server node", "</form>"))
	}
}

// TestStateNoteShort (GUI review 0.54, group C, R2 A1): the state cell of a device has only the first line of a
// long note; the panel of the row has the whole text.
func TestStateNoteShort(t *testing.T) {
	for in, want := range map[string]string{
		"idle: no renewal for longer than 7 days; an admin must confirm this device":     "idle: no renewal for longer than 7 days",
		"The exit node gw-1 has no tunnel to the server node n2.\nThe devices use gw-2.": "The exit node gw-1 has no tunnel to the server node n2.",
		"confirmation due on 2026-12-01":                                                 "confirmation due on 2026-12-01",
		strings.Repeat("word ", 30):                                                      strings.TrimSpace(strings.Repeat("word ", 16)) + " …",
	} {
		if got := stateNote(in); got != want {
			t.Errorf("stateNote(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTopologyAccessible (GUI review 0.54, group D, R3 H4 and the SVG links): the drawings are groups with a label
// (they have links), each link has a name; the server nodes with voter and leader are also in a table; the report
// switch says the risk in words and the history field has a unit.
func TestTopologyAccessible(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/topology", nil, nil).Body.String()
	if strings.Contains(b, `role="img"`) {
		t.Error(`an SVG with links has role="img"`)
	}
	if n := strings.Count(b, `role="group" aria-label="The`); n != 2 {
		t.Errorf("%d drawings with role group and a label, want 2", n)
	}
	for _, a := range regexp.MustCompile(`<a href="[^"]*"[^>]*>`).FindAllString(section(b, "<svg", "</svg>"), -1) {
		if !strings.Contains(a, "aria-label=") {
			t.Errorf("a link of the drawing without a name: %s", a)
		}
	}
	live := section(b, `class="topology live"`, "</svg>")
	for _, a := range regexp.MustCompile(`<a href="[^"]*"[^>]*>`).FindAllString(live, -1) {
		if !strings.Contains(a, "aria-label=") {
			t.Errorf("a link of the live graph without a name: %s", a)
		}
	}
	nodes := section(b, `<h2 id="h-nodes">Server nodes</h2>`, "</table>")
	for _, want := range []string{"<td>n1</td><td>voter, leader</td>", "<td>n2</td><td>non-voter</td>"} {
		if !strings.Contains(nodes, want) {
			t.Errorf("the table of the server nodes has no %q:\n%s", want, nodes)
		}
	}
	u := html.UnescapeString(b)
	if strings.Contains(u, "whom; high)") || !strings.Contains(u, "a change of high risk") {
		t.Error("the report switch does not say the risk in words")
	}
	if !strings.Contains(u, "History (for example 24h, at most 168h; empty: only the current paths)") {
		t.Error("the history field has no unit")
	}
}

// TestRecipientsNotInTitle (GUI review 0.54, group C, R4 M5): the post-quantum recipients of the backups (each about
// 2000 characters) are not in the title of the review; the review lists them below it.
func TestRecipientsNotInTitle(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	long := "age1pq1" + strings.Repeat("q", 1900)
	for _, c := range []struct {
		path string
		form url.Values
	}{
		{"/advanced/backup/recipients", url.Values{"recipients": {long + "\nage1pq1short"}}},
		{"/advanced/backup/holder", url.Values{"recipient": {long}}},
	} {
		w := e.req("POST", c.path, c.form, nil)
		loc := w.Header().Get("Location")
		if !strings.HasPrefix(loc, "/review/") {
			t.Fatalf("%s: no review: %d %s", c.path, w.Code, loc)
		}
		b := e.req("GET", loc, nil, nil).Body.String()
		if h1 := section(b, "<h1>", "</h1>"); len(h1) > 300 {
			t.Errorf("%s: a recipient in the title: %.200s", c.path, h1)
		}
		if !strings.Contains(section(b, "</h1>", "</main>"), long) {
			t.Errorf("%s: the review does not list the recipient", c.path)
		}
	}
}

// TestBreakable (GUI review 0.54, group C, R2 B1): a long value without spaces (an e-mail login, an ID) of a list cell
// can break after its punctuation, so that the columns of the actions stay in view; a short value stays as it is.
func TestBreakable(t *testing.T) {
	for in, want := range map[string]string{
		"carol.with.a.long.login@example.org":  "carol.<wbr>with.<wbr>a.<wbr>long.<wbr>login@<wbr>example.<wbr>org",
		"chg_0123456789abcdef0123456789abcdef": "chg_<wbr>0123456789abcdef0123456789abcdef",
		"10.87.0.16":                           "10.87.0.16",
		"profile:servers and <b>":              "profile:servers and &lt;b&gt;",
	} {
		if got := string(breakable(in)); got != want {
			t.Errorf("breakable(%q) = %q, want %q", in, got, want)
		}
	}
}
