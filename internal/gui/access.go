package gui

// The network access after a login on this device (plan 68 §4.6, ADR-0099): the result of the confirmation of the
// device, and the renewal at once.

import (
	"context"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devclient"
)

// accessBackend is a Backend that knows the confirmation of this device at the last login and can let the agent renew
// at once (AdminBackend). A backend without it (a test fake, the TUI) gives only "Logged in.".
type accessBackend interface {
	LoginConfirmation() *apiv1.DeviceConfirmation
	RenewNow(ctx context.Context) (bool, error)
}

var _ accessBackend = adminBackend{} // the compiler checks the optional interface

// LoginConfirmation is the confirmation of this device at the last login (nil: none).
func (b adminBackend) LoginConfirmation() *apiv1.DeviceConfirmation { return b.Confirmation }

// loginNotice is the notice after a login: "Logged in.", the result of the confirmation, and the renewal at once. The
// page This device then shows the state of the network access (it refreshes itself).
func (s *Server) loginNotice(ctx context.Context) string {
	n := "Logged in."
	ab, ok := s.b.(accessBackend)
	if !ok {
		return n
	}
	c := ab.LoginConfirmation()
	if t := admin.ConfirmationText(c, s.o.Now().Local(), false); t != "" {
		n += " " + t
	}
	if devclient.LoginClearsMark(c) { // S-550: also without a confirmation (the mark of connection.end_session)
		if _, err := ab.RenewNow(ctx); err == nil && admin.RenewAfterLogin(c) {
			n += " The agent renews the network access now."
		}
	}
	return n
}
