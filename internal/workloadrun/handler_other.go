//go:build !linux

package workloadrun

import (
	"errors"
	"net"
	"sync"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// handle is only on Linux: the command ends before (Harden).
func (s *Server) handle(c net.Conn, _ *serviceid.Identity) { _ = c.Close() }

const sigNone, sigTerm, sigKill = 0, 15, 9

var errNoGroup = errors.New("no process group")

type group struct {
	pgid int
	late sync.WaitGroup
}

func (g *group) signal(int) error { return errNoGroup }
