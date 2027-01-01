// Package workloadrun runs the handlers of magrathea workload run (plan 78, ADR-0106): one process of an executable for
// each accepted connection of an instance of a workload class, as inetd does. The process control is Linux code; on
// the other systems the functions give ErrNotLinux.
package workloadrun

import (
	"errors"
	"log/slog"
	"net"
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

// The limits of the command (plan 78 §4.1).
const (
	DefaultMaxHandlers          = 32
	MaxMaxHandlers              = 1024
	DefaultMaxHandlersPerCaller = 8
	DefaultTimeout              = 30 * time.Second
	MinTimeout                  = time.Second
	MaxTimeout                  = 24 * time.Hour
	// AcceptQueue is the queue of the listener of internal/embed: Config.MaxConns is MaxHandlers plus it.
	AcceptQueue = 64
)

// Config is the configuration of the handlers.
type Config struct {
	// Path is the absolute path of the executable; Args are its arguments (without the name).
	Path string
	Args []string
	// MaxHandlers is the limit of the handlers at the same time; Timeout the longest time of a handler.
	MaxHandlers int
	Timeout     time.Duration
	Log         *slog.Logger
}

// Server runs the handlers of the connections of a listener.
type Server struct {
	cfg Config
	log *slog.Logger
}

// New returns a server.
func New(cfg Config) *Server {
	if cfg.MaxHandlers <= 0 {
		cfg.MaxHandlers = DefaultMaxHandlers
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Server{cfg: cfg, log: log}
}

// Serve accepts the connections of l until Accept fails, and returns its error.
func (s *Server) Serve(l Listener) error {
	for {
		c, _, err := l.Accept()
		if err != nil {
			return err
		}
		_ = c.Close() // no handler yet (plan 78 step b)
	}
}
