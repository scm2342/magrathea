package tray

import (
	"regexp"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/userdocs"
)

// TestEventsInTheDocs (TRAY-09): the list of the notifications in doc/frontends.md has each event of Events, in
// the same order, with its key, and says which events are off by default.
func TestEventsInTheDocs(t *testing.T) {
	page, err := userdocs.Read("doc/frontends.md")
	if err != nil {
		t.Fatal(err)
	}
	const start = "- **Notifications** on these events"
	i := strings.Index(page, start)
	if i < 0 {
		t.Fatalf("doc/frontends.md has no line %q", start)
	}
	i += strings.Index(page[i:], "\n") + 1
	item := regexp.MustCompile("^  - `([a-z-]+)`( \\(off by default\\))?: ")
	type documented struct {
		key string
		off bool
	}
	var got []documented
	for _, line := range strings.Split(page[i:], "\n") {
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "    ") {
			continue // the next line of an item
		}
		m := item.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("doc/frontends.md: an item of the notifications without its key: %q", line)
		}
		got = append(got, documented{m[1], m[2] != ""})
	}
	var want []documented
	for _, e := range Events {
		want = append(want, documented{e.Key, !e.Default})
	}
	if len(got) != len(want) {
		t.Fatalf("doc/frontends.md lists %d events, the tray has %d:\n got %v\nwant %v", len(got), len(want), got, want)
	}
	for j := range want {
		if got[j] != want[j] {
			t.Errorf("doc/frontends.md, event %d: got %+v, want %+v", j+1, got[j], want[j])
		}
	}
}
