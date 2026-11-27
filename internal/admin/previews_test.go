package admin

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"connectrpc.com/connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestParallelPreviews (F01 of the security review of 0.11.0): many parallel previews of a user do not halt the
// state machine; a change applies at the same time, and the node answers after it.
func TestParallelPreviews(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	group := func(name string) *raftv1.Operation {
		id, err := c.NewID(ids.Group)
		if err != nil {
			t.Fatal(err)
		}
		return Op(&raftv1.CreateGroup{Id: id, Name: name})
	}
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Preview(ctx, group(fmt.Sprintf("p%d", i))); err != nil && connect.CodeOf(err) != connect.CodeResourceExhausted {
				errs <- err
			}
		}()
	}
	if _, err := c.Submit(ctx, group("ops")); err != nil {
		t.Fatalf("a change during 64 previews: %v", err)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("preview: %v", err)
	}
	if _, err := c.Submit(ctx, group("after")); err != nil {
		t.Fatalf("the node after the previews: %v", err)
	}
}
