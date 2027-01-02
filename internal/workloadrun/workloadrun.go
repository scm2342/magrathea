// Package workloadrun runs the handlers of magrathea workload run (plan 78, ADR-0106): one process of an executable for
// each accepted connection of an instance of a workload class, as inetd does. The process control is Linux code; on
// the other systems the functions give ErrNotLinux.
package workloadrun

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// ErrNotLinux is the error of the command on a system that is not Linux (plan 78 §1).
var ErrNotLinux = errors.New("magrathea workload run operates only on Linux")

// Listener is the part of an embed.Listener that the command uses (a fake in the tests).
type Listener interface {
	Accept() (net.Conn, *serviceid.Identity, error)
	Close() error
}

// The limits of the command (plan 78 §4.1) and the technical defaults of §4.3.
const (
	DefaultMaxHandlers          = 32
	MaxMaxHandlers              = 1024
	DefaultMaxHandlersPerCaller = 8
	DefaultTimeout              = 30 * time.Second
	MinTimeout                  = time.Second
	MaxTimeout                  = 24 * time.Hour
	// AcceptQueue is the queue of the listener of internal/embed: Config.MaxConns is MaxHandlers plus it.
	AcceptQueue = 64
	// KillGrace is the time between SIGTERM and SIGKILL to the process group of a handler.
	KillGrace = 2 * time.Second
	// Drain is the longest time that the command reads and drops the input after the end of a handler.
	Drain = 2 * time.Second
	// StopGrace is the time of the running handlers at the stop of the command (less than TimeoutStopSec of systemd).
	StopGrace = 10 * time.Second
)

// Config is the configuration of the handlers.
type Config struct {
	// Path is the absolute path of the executable; Args are its arguments (without the name).
	Path string
	Args []string
	// MaxHandlers is the limit of the handlers at the same time; Timeout the longest time of a handler.
	MaxHandlers int
	Timeout     time.Duration
	// Env is the environment of the command (nil: os.Environ()).
	Env []string
	// SecretPaths are the paths of the files of the secrets (the join file, the token files, the wrapping key, the
	// key directory): a variable whose value contains one of them is not in the environment of a handler.
	SecretPaths []string
	// User is the user of the handlers (nil: the user of the command).
	User *User
	// Stderr is the standard error of the handlers (nil: os.Stderr).
	Stderr io.Writer
	Log    *slog.Logger
}

// Server runs the handlers of the connections of a listener.
type Server struct {
	cfg       Config
	log       *slog.Logger
	env       []string      // the environment of the handlers without the identity
	places    chan struct{} // a place for each handler
	closing   chan struct{} // closed at Shutdown: no new handler
	closeOnce sync.Once
	wg        sync.WaitGroup
	killGrace time.Duration
	drain     time.Duration

	mu     sync.Mutex
	groups map[*group]bool // the process groups of the handlers whose main process runs
}

// New returns a server.
func New(cfg Config) *Server {
	if cfg.MaxHandlers <= 0 {
		cfg.MaxHandlers = DefaultMaxHandlers
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.Env == nil {
		cfg.Env = os.Environ()
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Server{cfg: cfg, log: log, env: baseEnv(cfg.Env, cfg.SecretPaths), places: make(chan struct{}, cfg.MaxHandlers), closing: make(chan struct{}),
		killGrace: KillGrace, drain: Drain, groups: map[*group]bool{}}
}

// Serve accepts the connections of l until Accept fails or Shutdown, and returns the error of Accept (nil after
// Shutdown). It calls Accept only when a place for a handler is free (plan 78 §4.6): the other connections wait in
// the queue of the listener.
func (s *Server) Serve(l Listener) error {
	for {
		select {
		case s.places <- struct{}{}:
		case <-s.closing:
			return nil
		}
		c, id, err := l.Accept()
		if err != nil {
			<-s.places
			select {
			case <-s.closing:
				return nil
			default:
				return err
			}
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.places }()
			s.handle(c, id)
		}()
	}
}

// Shutdown ends Serve (the caller closes the listener), gives the running handlers the time grace (a close of skip
// ends it: a second signal), then sends SIGTERM and SIGKILL to each process group, and waits until all handlers ended
// (plan 78 §4.7).
func (s *Server) Shutdown(grace time.Duration, skip <-chan struct{}) {
	s.closeOnce.Do(func() { close(s.closing) })
	ended := make(chan struct{})
	go func() { s.wg.Wait(); close(ended) }()
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-ended:
		return
	case <-t.C:
	case <-skip:
	}
	s.mu.Lock()
	for g := range s.groups { // under the lock: untrack waits, and g stays open
		s.terminate(g)
	}
	s.mu.Unlock()
	<-ended
}

// track records the process group of a handler until untrack.
func (s *Server) track(g *group) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups[g] = true
}

// untrack removes the process group of a handler whose main process ended: Shutdown sends no signal to it.
func (s *Server) untrack(g *group) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.groups, g)
}

// terminate sends SIGTERM to a process group, and SIGKILL after the grace time if the group still has a process.
// It does not wait. When the group is empty, no later signal follows: its number can belong to another group then.
// A refused signal gives a line at the level warn: the handlers then still run.
func (s *Server) terminate(g *group) {
	err := g.signal(sigTerm)
	if errors.Is(err, errNoGroup) {
		return
	}
	if err != nil {
		s.log.Warn("a handler does not stop: the signal was refused", "pgid", g.pgid, "error", err)
	}
	g.late.Add(1)
	go func() {
		defer g.late.Done()
		for end := time.Now().Add(s.killGrace); time.Now().Before(end); {
			time.Sleep(min(groupPoll, s.killGrace))
			if errors.Is(g.signal(sigNone), errNoGroup) {
				return
			}
		}
		if err := g.signal(sigKill); err != nil && !errors.Is(err, errNoGroup) {
			s.log.Warn("a handler does not stop: the signal was refused", "pgid", g.pgid, "error", err)
		}
	}()
}

// groupPoll is the time between two checks whether a process group is empty.
const groupPoll = 50 * time.Millisecond
