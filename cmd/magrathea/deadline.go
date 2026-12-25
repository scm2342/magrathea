package main

// The deadlines of the commands do not count the time of a question to a person (plan 67 B2, CLI-01, CLI-02). A
// command makes its context with deadline in place of context.WithTimeout; each read of an answer runs inside asking.
// While a question waits, each open deadline stops; after the answer it starts again with its full time, so that the
// calls after the answer (a submit, a signature) have the time that they had without the question.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/errtext"
	"golang.org/x/term"
)

// waits are the open deadlines of the process and the count of the questions that wait.
type waits struct {
	mu   sync.Mutex
	held int
	open map[*pausable]struct{}
}

var people = &waits{open: map[*pausable]struct{}{}}

// pausable is a context whose deadline stops while a person answers. Its Err is DeadlineExceeded at the end of the
// time, as the context of context.WithTimeout; a context made from it gets the same error. It has no fixed Deadline
// (the end moves). It has its own channel: a cancelCtx inside would give Canceled to the contexts made from it.
type pausable struct {
	d    time.Duration
	t    *time.Timer // nil while a question waits (people.mu)
	once sync.Once
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func (p *pausable) Deadline() (time.Time, bool) { return time.Time{}, false }
func (p *pausable) Done() <-chan struct{}       { return p.done }
func (p *pausable) Value(any) any               { return nil }

func (p *pausable) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

func (p *pausable) end(err error) {
	p.once.Do(func() {
		p.mu.Lock()
		p.err = err
		p.mu.Unlock()
		close(p.done)
	})
}

func (p *pausable) expire() { p.end(context.DeadlineExceeded) }

// deadline is context.WithTimeout(context.Background(), d) without the time of the questions.
func deadline(d time.Duration) (context.Context, context.CancelFunc) {
	return deadlineIn(context.Background(), d)
}

// deadline is the deadline of a command: also the end of the context of its caller (x.ctx; the TUI cancels a read of
// its palette with esc).
func (x cmdIO) deadline(d time.Duration) (context.Context, context.CancelFunc) {
	return deadlineIn(x.ctx, d)
}

// deadlineIn is deadline that also ends with parent (nil: no parent), with the error of parent.
func deadlineIn(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	p := &pausable{d: d, done: make(chan struct{})}
	w := people
	w.mu.Lock()
	w.open[p] = struct{}{}
	if w.held == 0 {
		p.t = time.AfterFunc(d, p.expire)
	}
	w.mu.Unlock()
	stop := func() bool { return false }
	if parent != nil && parent.Done() != nil {
		stop = context.AfterFunc(parent, func() { p.end(parent.Err()) })
	}
	return p, func() {
		stop()
		w.mu.Lock()
		delete(w.open, p)
		if p.t != nil {
			p.t.Stop()
		}
		w.mu.Unlock()
		p.end(context.Canceled)
	}
}

// asking stops each open deadline until the returned function runs (the answer came).
func asking() func() {
	w := people
	w.mu.Lock()
	w.held++
	if w.held == 1 {
		for p := range w.open {
			if p.t != nil {
				p.t.Stop()
				p.t = nil
			}
		}
	}
	w.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.held--
			if w.held > 0 {
				return
			}
			for p := range w.open {
				if p.Err() == nil {
					p.t = time.AfterFunc(p.d, p.expire)
				}
			}
		})
	}
}

// askingReader is an input whose reads are questions to a person (for code that reads lines itself).
type askingReader struct{ r io.Reader }

func (a askingReader) Read(b []byte) (int, error) {
	defer asking()()
	return a.r.Read(b)
}

// askLine reads the answer of one line.
func askLine(r io.Reader) (string, error) {
	defer asking()()
	return bufio.NewReader(r).ReadString('\n')
}

// askString reads the answer of one line from a reader that the command keeps.
func askString(r *bufio.Reader) (string, error) {
	defer asking()()
	return r.ReadString('\n')
}

// askPassword reads a secret from the terminal without echo.
func askPassword(fd int) ([]byte, error) {
	defer asking()()
	return term.ReadPassword(fd)
}

// deadlineText is the message of an ended deadline: the cause and the next step (plan 53 checklist rule 3).
func deadlineText(err error) string {
	if !errors.Is(err, context.DeadlineExceeded) {
		return err.Error()
	}
	return "no answer of a server node in time (the network or the server nodes are slow or not reachable); " +
		"check the connection with magrathea status, then try again (magrathea change list shows a change set that " +
		"was submitted)"
}

// socketError is the error of the agent socket for all commands (plan 67 B8, CLI-11): the path, the cause and the
// next step (errtext.AgentText).
type socketError struct {
	path string
	err  error
}

func (e socketError) Error() string {
	return "agent socket " + e.path + ": " + errtext.Text(e.err, errtext.CLI)
}
func (e socketError) Unwrap() error { return e.err }

func socketErr(path string, err error) error { return socketError{path, err} }

// cliText is the text of the error of a command: the text of errtext, or the text of socketErr as it is.
func cliText(err error) string {
	var se socketError
	if errors.As(err, &se) {
		return err.Error()
	}
	return errtext.Text(err, errtext.CLI)
}
