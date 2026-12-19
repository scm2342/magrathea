package devclient

import (
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devservice"
)

// TestOfferedServices (plan 61 §8): the services of the bundle with an end in the future or none count; the line
// "this device offers N services" only with at least one.
func TestOfferedServices(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	b := &apiv1.ConfigBundle{Services: []*apiv1.ServiceConfig{{Name: "a"}, {Name: "b", EndMs: 2_000_000},
		{Name: "old", EndMs: 999_999}}}
	if n := devservice.OfferedServices(b, now); n != 2 {
		t.Errorf("offered: %d", n)
	}
	if l := ServiceNotices(&localv1.GetStatusResponse{ServicesOffered: 2}); len(l) != 1 ||
		l[0] != "this device offers 2 services in the network (magrathea services list)" {
		t.Errorf("the line: %q", l)
	}
	if l := ServiceNotices(&localv1.GetStatusResponse{}); l != nil {
		t.Errorf("no service: %q", l)
	}
}
