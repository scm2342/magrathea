package gui

// The network access after a login on this device (plan 68 §4.6, ADR-0099): the result of the confirmation of the
// device, and the renewal at once.

import (
	"context"
	"strconv"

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

// loginResult is the result of a login for the page after it: the notice "Logged in." with the result of the
// confirmation and the renewal at once; a failed confirmation as the warning warn, apart from the notice (the gallery
// review H1); and the number of the own WireGuard peers that end with the network access (M6).
type loginResult struct {
	notice, warn string
	peers        int
}

// loginNotice is the result of a login. The page This device then shows the state of the network access (it
// refreshes itself).
func (s *Server) loginNotice(ctx context.Context) loginResult {
	res := loginResult{notice: "Logged in."}
	ab, ok := s.b.(accessBackend)
	if !ok {
		return res
	}
	c := ab.LoginConfirmation()
	if t := admin.ConfirmationText(c, s.o.Now().Local(), false); t != "" {
		if c.GetResult() == "failed" {
			res.warn = t
		} else {
			res.notice += " " + t
		}
	}
	if devclient.LoginClearsMark(c) { // S-550: also without a confirmation (the mark of connection.end_session)
		if _, err := ab.RenewNow(ctx); err == nil && admin.RenewAfterLogin(c) {
			res.notice += " The agent renews the network access now."
		}
	}
	if c.GetResult() == "confirmed" { // as the CLI: the peers that end with the network access (plan 68 §4.7)
		who, err := s.b.WhoAmI(ctx)
		if v, err2 := s.b.WireGuard(ctx); err == nil && err2 == nil {
			res.peers = admin.PeersToRenew(v, who.GetLogin())
		}
	}
	return res
}

// path adds the warning and the peers of a login to the path of a page (the query parameters warn and peers).
func (l loginResult) path(path string) string {
	if l.warn != "" {
		path = withQuery(path, "warn="+urlQuery(l.warn))
	}
	if l.peers > 0 {
		path = withQuery(path, "peers="+strconv.Itoa(l.peers))
	}
	return path
}

// peersText is the line of a page after a login about the own WireGuard peers that end with the network access.
func peersText(n int) string {
	return admin.PeersRenewText(n, "\"Renew all my peers\" on the page WireGuard")
}
