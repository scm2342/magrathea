package admin

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestDeviceFilterService (release 0.47, plan 56): the filter "service" selects the proxies of the Kubernetes
// Services that are not revoked; K8sServiceText names the Service of a proxy.
func TestDeviceFilterService(t *testing.T) {
	proxy := &apiv1.Device{State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, K8SCluster: "prod", K8SService: "tools/gitlab"}
	gone := &apiv1.Device{State: apiv1.DeviceState_DEVICE_STATE_REVOKED, K8SCluster: "prod", K8SService: "tools/wiki"}
	laptop := &apiv1.Device{State: apiv1.DeviceState_DEVICE_STATE_ACTIVE}
	if _, err := ParseDeviceStateFilter("service"); err != nil {
		t.Fatal(err)
	}
	if !MatchDeviceState(proxy, "service") || MatchDeviceState(gone, "service") || MatchDeviceState(laptop, "service") {
		t.Error("the filter service")
	}
	if !MatchDeviceState(proxy, "active") || !MatchDeviceState(laptop, "current") {
		t.Error("the other filters")
	}
	if K8sServiceText(proxy) != "service tools/gitlab of the Kubernetes cluster prod" || K8sServiceText(laptop) != "" {
		t.Errorf("K8sServiceText: %q %q", K8sServiceText(proxy), K8sServiceText(laptop))
	}
}
