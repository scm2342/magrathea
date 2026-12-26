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

// loginNotice is the notice after a login: "Logged in.", the result of the confirmation, and the renewal at once. A
// failed confirmation is the warning warn, apart from the notice (the gallery review H1). The page This device then
// shows the state of the network access (it refreshes itself).
func (s *Server) loginNotice(ctx context.Context) (notice, warn string) {
	notice = "Logged in."
	ab, ok := s.b.(accessBackend)
	if !ok {
		return notice, ""
	}
	c := ab.LoginConfirmation()
	if t := admin.ConfirmationText(c, s.o.Now().Local(), false); t != "" {
		if c.GetResult() == "failed" {
			warn = t
		} else {
			notice += " " + t
		}
	}
	if devclient.LoginClearsMark(c) { // S-550: also without a confirmation (the mark of connection.end_session)
		if _, err := ab.RenewNow(ctx); err == nil && admin.RenewAfterLogin(c) {
			notice += " The agent renews the network access now."
		}
	}
	return notice, warn
}

// withWarn adds the warning of a login to the path of a page (the query parameter warn; "": the path).
func withWarn(path, warn string) string {
	if warn == "" {
		return path
	}
	return withQuery(path, "warn="+urlQuery(warn))
}
