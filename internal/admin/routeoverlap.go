package admin

import (
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/devclient"
)

// RouteOverlapText is the warning of the routes of Magrathea that overlap a local network of the device (questions
// 534, 535), for the device lists. Empty: no overlap. The device reports it itself (ADR-0014): information only.
func RouteOverlapText(list []*apiv1.RouteOverlap) string {
	var parts []string
	for _, o := range list {
		if l := devclient.OverlapLine(o.GetRoute(), o.GetPath(), o.GetNetwork()); l != "" {
			parts = append(parts, l)
		}
	}
	return strings.Join(parts, "; ")
}
