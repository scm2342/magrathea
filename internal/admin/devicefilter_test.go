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

// TestDeviceFilter (plan 67 B22): the owner, a group of the owner or of the device, the start of the name, and the
// state; an empty filter selects all devices but the revoked ones.
func TestDeviceFilter(t *testing.T) {
	d := &apiv1.Device{Name: "build-17", Owner: "profile:ci", Groups: []string{"ci"}, DeviceGroups: []string{"eu"},
		State: apiv1.DeviceState_DEVICE_STATE_PENDING}
	for _, c := range []struct {
		f    DeviceFilter
		want bool
	}{
		{DeviceFilter{}, true},
		{DeviceFilter{State: "pending", Owner: "profile:ci", Group: "eu", Name: "build"}, true},
		{DeviceFilter{Group: "ci"}, true},
		{DeviceFilter{Owner: "alice"}, false},
		{DeviceFilter{Group: "kiosk"}, false},
		{DeviceFilter{Name: "uild"}, false},
		{DeviceFilter{State: "active"}, false},
	} {
		if got := c.f.Match(d); got != c.want {
			t.Errorf("%+v: %v", c.f, got)
		}
	}
}

// TestDeviceFilterWorkload (plan 73): the filter "service" also selects the instances of a workload class;
// WorkloadInstanceText names the class and the place of the keys.
func TestDeviceFilterWorkload(t *testing.T) {
	inst := &apiv1.Device{Name: "a.app", WorkloadClass: "app", WorkloadKeys: "memory"}
	if !MatchDeviceState(inst, "service") {
		t.Error("the filter service does not select the instance")
	}
	if got := WorkloadInstanceText(inst); got != "instance of the workload class app (keys: memory)" {
		t.Errorf("the text: %q", got)
	}
	if WorkloadInstanceText(&apiv1.Device{Name: "laptop"}) != "" {
		t.Error("a laptop is an instance")
	}
}
