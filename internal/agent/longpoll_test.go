package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
)

// TestLongPollEnded: the server knows the deadline of the long-poll (the timeout header) and answers
// deadline_exceeded when it ends. That answer can come before the timer of the client fires; it is the normal end
// of the long-poll, not an error (found by check: TestKeyRotation "step after the rotation: deadline_exceeded").
func TestLongPollEnded(t *testing.T) {
	ctx := context.Background()
	wctx, cancel := context.WithTimeout(ctx, time.Hour) // the timer of the client has not fired yet
	defer cancel()
	if !longPollEnded(ctx, wctx, connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)) {
		t.Error("deadline_exceeded of the server: not the end of the long-poll")
	}
	if longPollEnded(ctx, wctx, connect.NewError(connect.CodeUnavailable, errors.New("down"))) {
		t.Error("unavailable: the end of the long-poll")
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if longPollEnded(stopped, wctx, connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)) {
		t.Error("the caller stopped: the end of the long-poll")
	}
	ended, end := context.WithTimeout(ctx, 0)
	defer end()
	if !longPollEnded(ctx, ended, connect.NewError(connect.CodeCanceled, context.DeadlineExceeded)) {
		t.Error("the timer of the client: not the end of the long-poll")
	}
}
