package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// slowFake is a backend whose reads wait until the call ends.
type slowFake struct {
	*fake
	debugWaits []time.Duration
}

func (f *slowFake) Users(ctx context.Context) ([]*apiv1.User, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (f *slowFake) DebugQuery(ctx context.Context, device, scope, level, origin string, wait time.Duration) (
	*apiv1.GetDebugAnswerResponse, error) {
	f.debugWaits = append(f.debugWaits, wait)
	return f.fake.DebugQuery(ctx, device, scope, level, origin, wait)
}

// TestToolDeadline (MCP-07, plan 67 B9): each tool call has a deadline and ends with an error that names it; a
// debug query waits less than its deadline and less than the common timeout of a client (60 s), and its
// description tells the wait.
func TestToolDeadline(t *testing.T) {
	old := toolDeadline
	toolDeadline = 100 * time.Millisecond
	t.Cleanup(func() { toolDeadline = old })
	b := &slowFake{fake: &fake{}}
	cs := connect2(t, b, Options{})
	start := time.Now()
	text, isErr := call(t, cs, "list_users", map[string]any{})
	if !isErr || !strings.Contains(text, "no answer in 100ms") || time.Since(start) > 5*time.Second {
		t.Errorf("list_users: %v %q after %s", isErr, text, time.Since(start))
	}
	if _, isErr := call(t, cs, "debug_get_state", map[string]any{"device": "db"}); isErr ||
		len(b.debugWaits) != 1 || b.debugWaits[0] >= 60*time.Second || debugDeadline() <= b.debugWaits[0] {
		t.Errorf("debug_get_state: error %v, waits %v, deadline %s", isErr, b.debugWaits, debugDeadline())
	}
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if strings.HasPrefix(tool.Name, "debug_get_") && !strings.Contains(tool.Description, "waits up to 45 s") {
			t.Errorf("%s: no wait text: %q", tool.Name, tool.Description)
		}
	}
}
