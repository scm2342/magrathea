//go:build !linux

package workloadrun

import (
	"net"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// handle is only on Linux: the command ends before (Harden).
func (s *Server) handle(c net.Conn, _ *serviceid.Identity) { _ = c.Close() }

func signalGroup(int, bool) error { return nil }
