package gui

import (
	"context"
	"net/http"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// networkOptions reads the options of the network from the network document (the export of the type options): the
// current values of the switches that have no read call of their own (GUI review 0.54: the debug sessions of the
// network). nil: not known (an older server node, or the roles do not permit the export).
func (s *Server) networkOptions(r *http.Request) *netdoc.Options {
	var res *apiv1.ExportResponse
	if err := s.do(r, func(ctx context.Context) (err error) {
		res, err = s.b.ExportDocument(ctx, []string{netdoc.TypeOptions})
		return err
	}); err != nil {
		return nil
	}
	d, err := netdoc.Parse(res.GetDocument())
	if err != nil {
		return nil
	}
	return d.Options
}

// debugAllowedText is the current value of the debug sessions of the network: "on", "off" or "not known".
func (s *Server) debugAllowedText(r *http.Request) string {
	o := s.networkOptions(r)
	switch {
	case o == nil || o.DebugAllowed == nil:
		return "not known"
	case *o.DebugAllowed:
		return "on"
	}
	return "off"
}
