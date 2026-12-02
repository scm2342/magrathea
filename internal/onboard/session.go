package onboard

// Session runs the engine in its own goroutine for a frontend in another process or thread (the agent socket, the
// Android core): the questions wait for Answer, the notices and the result go to Watch.

import (
	"context"
	"errors"
	"sync"
	"time"
)

// OpenQuestion is a question of a session with its ID (the answer names it).
type OpenQuestion struct {
	ID uint64
	Question
}

// SeqNotice is a notice of a session with its sequence number.
type SeqNotice struct {
	Seq uint64
	Notice
}

// Snapshot is the state of a session.
type Snapshot struct {
	Seq      uint64
	Question *OpenQuestion // nil: no open question
	Notices  []SeqNotice   // the notices after the sequence number of Watch
	Done     bool
	Err      string // done with an error (also a cancel)
	Result   Result
}

// ErrNotOpen: an answer to a question that is not open.
var ErrNotOpen = errors.New("onboard: this question is not open")

// Session is a run of the engine.
type Session struct {
	mu       sync.Mutex
	seq      uint64
	question *OpenQuestion
	answers  chan sessionAnswer
	notices  []SeqNotice
	done     bool
	err      string
	result   Result
	changed  chan struct{} // closed at each change
	cancel   context.CancelFunc
	ended    chan struct{} // closed when the engine returned
	watched  time.Time     // the last Watch (S-50)
	asked    time.Time     // the time of the open question
	now      func() time.Time
}

// Limits of an abandoned session (S-50): no Watch for watchIdle (a frontend watches each 30 s), or an open question
// for questionIdle.
const (
	watchIdle    = 2 * time.Minute
	questionIdle = 15 * time.Minute
)

type sessionAnswer struct {
	id   uint64
	text string
}

// Start runs the engine with env and o until it ends; onDone (may be nil) gets the result.
func Start(env Env, o Options, onDone func(Result, error)) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{answers: make(chan sessionAnswer, 1), changed: make(chan struct{}), cancel: cancel,
		ended: make(chan struct{}), now: time.Now}
	s.watched = s.now()
	go func() {
		defer close(s.ended)
		r, err := Run(ctx, s, env, o)
		s.mu.Lock()
		s.done, s.result, s.question = true, r, nil
		if err != nil {
			s.err = err.Error()
		}
		s.bump()
		s.mu.Unlock()
		cancel()
		if onDone != nil {
			onDone(r, err)
		}
	}()
	return s
}

// bump marks a change (the caller holds mu).
func (s *Session) bump() {
	s.seq++
	close(s.changed)
	s.changed = make(chan struct{})
}

// Ask is the UI of the engine: the question waits for Answer.
func (s *Session) Ask(ctx context.Context, q Question) (string, error) {
	s.mu.Lock()
	s.bump()
	id := s.seq
	s.question = &OpenQuestion{ID: id, Question: q}
	s.asked = s.now()
	s.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case a := <-s.answers:
			if a.id != id {
				continue // an answer to an older question
			}
			s.mu.Lock()
			s.question = nil
			s.bump()
			s.mu.Unlock()
			return a.text, nil
		}
	}
}

// Tell is the UI of the engine: the notice goes to Watch.
func (s *Session) Tell(n Notice) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bump()
	s.notices = append(s.notices, SeqNotice{Seq: s.seq, Notice: n})
}

// Watch waits (at most wait) for a change after the sequence number after, and returns the state.
func (s *Session) Watch(ctx context.Context, after uint64, wait time.Duration) Snapshot {
	s.mu.Lock()
	s.watched = s.now()
	if s.seq <= after && !s.done && wait > 0 {
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-ch:
		case <-time.After(wait):
		}
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	s.watched = s.now()
	out := Snapshot{Seq: s.seq, Question: s.question, Done: s.done, Err: s.err, Result: s.result}
	for _, n := range s.notices {
		if n.Seq > after {
			out.Notices = append(out.Notices, n)
		}
	}
	return out
}

// Answer answers the open question id.
func (s *Session) Answer(id uint64, text string) error {
	s.mu.Lock()
	open := s.question != nil && s.question.ID == id
	s.mu.Unlock()
	if !open {
		return ErrNotOpen
	}
	select {
	case s.answers <- sessionAnswer{id: id, text: text}:
		return nil
	default:
		return errors.New("onboard: an answer is already waiting")
	}
}

// Cancel stops the session.
func (s *Session) Cancel() { s.cancel() }

// Ended is closed when the engine of the session returned (after Cancel: when it stopped).
func (s *Session) Ended() <-chan struct{} { return s.ended }

// Abandoned reports whether no frontend watched the session for watchIdle, or its question is open for
// questionIdle (S-50: another start can then end it).
func (s *Session) Abandoned() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return false
	}
	now := s.now()
	return now.Sub(s.watched) > watchIdle || (s.question != nil && now.Sub(s.asked) > questionIdle)
}

// Done reports whether the session ended.
func (s *Session) Done() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done
}
