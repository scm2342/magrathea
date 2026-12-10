package hooks

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/gateway"
)

// Watcher is the view of the service on the agent (devclient.Socket).
type Watcher interface {
	WatchStatus(ctx context.Context, known string, wait time.Duration) (*localv1.GetStatusResponse, string, error)
}

// Service watches the agent and runs the hooks at each event.
type Service struct {
	Dial        func(ctx context.Context) (Watcher, error)
	RoutingPath string        // routing.json of the agent (the routes of this host as a gateway)
	Runner      *Runner       // the hooks
	Log         *slog.Logger  //
	Wait        time.Duration // the long-poll; default 30 s (also the longest delay of routes-changed)
	now         func() time.Time
	prev        *Event
	known       string
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Current returns the event of the current state (magrathea hooks -print).
func (s *Service) Current(ctx context.Context, w Watcher) (Event, error) {
	st, _, err := w.WatchStatus(ctx, "", 0)
	if err != nil {
		return Event{}, err
	}
	return snapshot(st, s.routing(), s.clock()), nil
}

// routing reads routing.json; nil without one.
func (s *Service) routing() *gateway.File {
	b, err := os.ReadFile(s.RoutingPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.Log.Warn("hooks: routing.json not read", "error", err)
		}
		return nil
	}
	f, err := gateway.Parse(b)
	if err != nil {
		s.Log.Warn("hooks: routing.json not read", "error", err)
		return nil
	}
	return f
}

// Step waits for a new status (at most Wait), and runs the hooks for each change.
func (s *Service) Step(ctx context.Context, w Watcher) error {
	wait := s.Wait
	if wait <= 0 {
		wait = 30 * time.Second
	}
	st, hash, err := w.WatchStatus(ctx, s.known, wait)
	if err != nil {
		return err
	}
	s.known = hash
	cur := snapshot(st, s.routing(), s.clock())
	for _, name := range changes(s.prev, &cur) {
		ev := cur
		ev.Event = name
		s.Log.Info("hooks: event", "event", name)
		s.Runner.Run(ctx, ev)
	}
	s.prev = &cur
	return nil
}

// Run calls Step until ctx ends; without the agent it tries again each 10 s.
func (s *Service) Run(ctx context.Context) {
	var w Watcher
	var lastErr string
	for ctx.Err() == nil {
		var err error
		if w == nil {
			w, err = s.Dial(ctx)
		}
		if err == nil {
			err = s.Step(ctx, w)
		}
		if err == nil {
			lastErr = ""
			continue
		}
		w = nil
		if msg := err.Error(); msg != lastErr && ctx.Err() == nil {
			s.Log.Warn("hooks: the agent does not answer; again in 10 s", "error", err)
			lastErr = msg
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}
