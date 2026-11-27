package telemetry

import (
	"context"
	"fmt"
	"github.com/scm2342/magrathea/internal/textsafe"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Entry is a log record of the ring buffer (plans/12: `magrathea monitor logs`).
type Entry struct {
	Seq       uint64
	Time      time.Time
	Level     slog.Level
	Message   string
	Component string            // the attribute "component", or the logger group
	Attrs     map[string]string // the other attributes, as text
}

// Ring keeps the recent log records of the process in memory (bounded), for `magrathea monitor logs` without a
// collector (plans/12). The secrets rule of the logs applies (no keys, tokens or signatures in log attributes).
type Ring struct {
	mu      sync.Mutex
	entries []Entry // a circular buffer of size cap
	next    uint64  // the sequence number of the next record
	notify  chan struct{}
}

// NewRing returns a ring of size records.
func NewRing(size int) *Ring {
	return &Ring{entries: make([]Entry, 0, size), next: 1, notify: make(chan struct{})}
}

func (r *Ring) add(e Entry) {
	r.mu.Lock()
	e.Seq = r.next
	r.next++
	if len(r.entries) < cap(r.entries) {
		r.entries = append(r.entries, e)
	} else {
		r.entries[(e.Seq-1)%uint64(cap(r.entries))] = e
	}
	close(r.notify)
	r.notify = make(chan struct{})
	r.mu.Unlock()
}

// Since returns the records after the sequence number seq (0: all) at or above the level, of the component (empty:
// all), the oldest first, and a channel that closes at the next record.
func (r *Ring) Since(seq uint64, level slog.Level, component string) ([]Entry, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Entry
	n := uint64(len(r.entries))
	first := r.next - n // the oldest sequence number in the ring
	for s := max(seq+1, first); s < r.next; s++ {
		e := r.entries[(s-1)%uint64(cap(r.entries))]
		if e.Level >= level && (component == "" || e.Component == component) {
			out = append(out, e)
		}
	}
	return out, r.notify
}

// Handler returns a slog handler that writes to next and to the ring.
func (r *Ring) Handler(next slog.Handler) slog.Handler { return &ringHandler{ring: r, next: next} }

type ringHandler struct {
	ring   *Ring
	next   slog.Handler
	attrs  []slog.Attr
	groups []string
}

func (h *ringHandler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *ringHandler) Handle(ctx context.Context, rec slog.Record) error {
	// Text of other parties (a URL path, a login) is in the records: the ring keeps it clean for the terminals and
	// the AI agents of the admins (F33 of the security review).
	e := Entry{Time: rec.Time, Level: rec.Level, Message: textsafe.Clean(rec.Message), Attrs: map[string]string{}}
	if len(h.groups) > 0 {
		e.Component = h.groups[0]
	}
	add := func(a slog.Attr) bool {
		if a.Key == "component" {
			e.Component = textsafe.Clean(a.Value.String())
		} else if a.Key != "" {
			e.Attrs[textsafe.Clean(a.Key)] = textsafe.Clean(fmt.Sprint(a.Value.Resolve().Any()))
		}
		return true
	}
	for _, a := range h.attrs {
		add(a)
	}
	rec.Attrs(add)
	h.ring.add(e)
	return h.next.Handle(ctx, rec)
}

func (h *ringHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ringHandler{ring: h.ring, next: h.next.WithAttrs(attrs), attrs: append(append([]slog.Attr{}, h.attrs...), attrs...),
		groups: h.groups}
}

func (h *ringHandler) WithGroup(name string) slog.Handler {
	return &ringHandler{ring: h.ring, next: h.next.WithGroup(name), attrs: h.attrs, groups: append(append([]string{}, h.groups...), name)}
}

// ParseLevel parses a level name (debug, info, warn, error; empty: info).
func ParseLevel(s string) (slog.Level, error) {
	var l slog.Level
	if s == "" {
		return slog.LevelInfo, nil
	}
	err := l.UnmarshalText([]byte(strings.ToLower(s)))
	return l, err
}
