package admin

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestRouteOverlapText (questions 534, 535): the warning of the routes that overlap a local network of the device, for
// the device lists and the local status; with the local network when the status has it.
func TestRouteOverlapText(t *testing.T) {
	for _, c := range []struct {
		o    []*apiv1.RouteOverlap
		want string
	}{
		{nil, ""},
		{[]*apiv1.RouteOverlap{{Route: "192.168.0.0/16", Path: "underlay"}},
			"the route 192.168.0.0/16 overlaps a local network: a part stays on the local network"},
		{[]*apiv1.RouteOverlap{{Route: "192.168.0.0/16", Path: "underlay", Network: "192.168.1.0/24"},
			{Route: "10.87.0.0/16", Path: "tunnel", Network: "10.0.0.0/8"},
			{Route: "172.16.0.0/12", Path: "unclear", Network: "172.16.0.0/12"}},
			"the route 192.168.0.0/16 overlaps the local network 192.168.1.0/24: a part stays on the local network; " +
				"the route 10.87.0.0/16 overlaps the local network 10.0.0.0/8: a part of the local network goes " +
				"into the tunnel; the route 172.16.0.0/12 overlaps the local network 172.16.0.0/12: the system decides"},
		{[]*apiv1.RouteOverlap{{Route: "10.0.0.0/8", Path: "other"}}, ""},
	} {
		if got := RouteOverlapText(c.o); got != c.want {
			t.Errorf("%v:\n got %q\nwant %q", c.o, got, c.want)
		}
	}
}
