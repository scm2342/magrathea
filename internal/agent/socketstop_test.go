package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
)

// TestSocketFailure (S-384, ADR-0088): when the socket of a joined agent fails (on Windows: another program holds the
// name of the pipe), the agent stops with the error, and the service manager starts it again; with fatal false (Unix)
// it only logs. The end of ctx is no failure.
func TestSocketFailure(t *testing.T) {
	held := errors.New("winpipe: the pipe exists")
	for _, fatal := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		var got error
		stopped := false
		serveSocketOrStop(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), fatal,
			func(context.Context) error { return held }, func(err error) { got, stopped = err, true; cancel() })
		if stopped != fatal || (fatal && !errors.Is(got, held)) {
			t.Errorf("fatal %v: stopped %v, error %v", fatal, stopped, got)
		}
		cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	serveSocketOrStop(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), true,
		func(context.Context) error { return context.Canceled }, func(err error) { t.Errorf("stop after the end: %v", err) })
}
