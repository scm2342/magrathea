package nebularun

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"syscall"

	"github.com/slackhq/nebula/logging"

	"github.com/scm2342/magrathea/internal/connstat"
)

// newLogger is the logger of Nebula with one change (the field test of 2026-12-08, question 421): a handshake that
// fails at once with "network is unreachable" (an IPv6 address of a peer on a network without IPv6) is logged at the
// level debug, not as an error. It is normal there, and the errors hid the real errors in the log. The level and the
// format of the configuration (logging.ApplyConfig) still apply.
func newLogger(w io.Writer) *slog.Logger { return newRecordedLogger(w, nil) }

// newRecordedLogger is newLogger with the recorder of the new tunnels (plan 65 §2) before the handler of Nebula; nil:
// none. The settings of logging.ApplyConfig still go to the root handler.
func newRecordedLogger(w io.Writer, rec *connstat.Recorder) *slog.Logger {
	root := logging.NewHandler(w)
	var h slog.Handler = root
	if rec != nil {
		h = rec.Handler(root)
	}
	return slog.New(quietHandler{Handler: h, root: root})
}

// quietHandler wraps the handler of Nebula (with its attributes) and keeps the root for the settings.
type quietHandler struct {
	slog.Handler
	root *logging.Handler
}

func (q quietHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level == slog.LevelError && r.Message == "Failed to send handshake message" && unreachable(r) {
		if !q.Handler.Enabled(ctx, slog.LevelDebug) {
			return nil
		}
		d := slog.NewRecord(r.Time, slog.LevelDebug, r.Message, r.PC)
		r.Attrs(func(a slog.Attr) bool { d.AddAttrs(a); return true })
		return q.Handler.Handle(ctx, d)
	}
	return q.Handler.Handle(ctx, r)
}

func (q quietHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return quietHandler{Handler: q.Handler.WithAttrs(attrs), root: q.root}
}

func (q quietHandler) WithGroup(name string) slog.Handler {
	return quietHandler{Handler: q.Handler.WithGroup(name), root: q.root}
}

// The settings of logging.ApplyConfig go to the root handler.
func (q quietHandler) SetLevel(l slog.Level)      { q.root.SetLevel(l) }
func (q quietHandler) SetFormat(f string) error   { return q.root.SetFormat(f) }
func (q quietHandler) SetDisableTimestamp(v bool) { q.root.SetDisableTimestamp(v) }

// unreachable reports whether the attribute "error" of r is ENETUNREACH.
func unreachable(r slog.Record) bool {
	found := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			if err, ok := a.Value.Any().(error); ok && errors.Is(err, syscall.ENETUNREACH) {
				found = true
			}
			return false
		}
		return true
	})
	return found
}
