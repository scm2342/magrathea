package tui

import (
	"context"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestReadDoneLines (S-500, SR-2026-12-23): the output of a read command of the palette keeps its lines; the other
// control characters become visible escapes.
func TestReadDoneLines(t *testing.T) {
	now := time.Now()
	m := newModel(context.Background(), &fake{who: &apiv1.WhoAmIResponse{}}, Options{Now: func() time.Time { return now }})
	m.readDone(readDoneMsg{title: "reports", out: "first\nsecond \x1b[31mred\n"})
	if m.out == nil || len(m.out.lines) != 2 || m.out.lines[0] != "first" || m.out.lines[1] != `second \x1b[31mred` {
		t.Fatalf("the lines: %#v", m.out)
	}
}
