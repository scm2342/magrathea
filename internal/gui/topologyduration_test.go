package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestTopologyHistoryDuration: the history of the live paths accepts days, and the review names it in words, not as
// a Go duration ("history 48h0m0s", "history 0s").
func TestTopologyHistoryDuration(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.reviewOf("history", "POST", "/topology/paths", url.Values{"on": {"on"}, "history": {"2d"}})
	if !strings.Contains(b, "history 2 days") || strings.Contains(b, "48h0m0s") {
		t.Errorf("the review of the history: %s", b)
	}
	b = e.reviewOf("no history", "POST", "/topology/paths", url.Values{"on": {"on"}})
	if strings.Contains(b, "history 0s") || !strings.Contains(b, "no history") {
		t.Errorf("the review without a history: %s", b)
	}
}
