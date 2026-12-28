package admin

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func TestDeviceLimitTexts(t *testing.T) {
	for _, c := range []struct {
		in      string
		inherit bool
		want    int64
		err     bool
	}{{"20", false, 20, false}, {"off", false, 0, false}, {"inherit", true, -1, false}, {"", true, -1, false},
		{"inherit", false, 0, true}, {"", false, 0, true}, {"0", true, 0, true}, {"-3", true, 0, true}, {"many", true, 0, true}} {
		if got, err := ParseDeviceLimit(c.in, c.inherit); (err != nil) != c.err || (err == nil && got != c.want) {
			t.Errorf("ParseDeviceLimit(%q, %v) = %d, %v", c.in, c.inherit, got, err)
		}
	}
	for _, c := range []struct {
		count, limit int64
		want         string
	}{{15, 20, ""}, {16, 20, "16 of 20"}, {20, 20, "is refused"}, {25, 20, "is refused"}, {500, 0, ""}} {
		got := DeviceLimitNotice(&apiv1.WhoAmIResponse{DeviceCount: c.count, DeviceLimit: c.limit})
		if (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("the notice of %d of %d: %q", c.count, c.limit, got)
		}
	}
	if got := UserDevicesText(&apiv1.User{DeviceCount: 3, DeviceLimit: 20}) + "|" + UserDevicesText(&apiv1.User{DeviceCount: 3}) +
		"|" + UserDevicesText(&apiv1.User{RemovedMs: 1}); got != "3 of 20|3|" {
		t.Errorf("the texts of the list: %s", got)
	}
	// S-612: before the gate, no server node refuses a device: no notice, and the lists say it.
	if got := DeviceLimitNotice(&apiv1.WhoAmIResponse{DeviceCount: 25, DeviceLimit: 20, DeviceLimitWaits: true}); got != "" {
		t.Errorf("a notice of a limit that does not apply: %q", got)
	}
	if got := UserDevicesText(&apiv1.User{DeviceCount: 25, DeviceLimit: 20, DeviceLimitWaits: true}) + "|" +
		NetworkDeviceLimitText(&apiv1.ListNodesResponse{DeviceLimit: 20, DeviceLimitWaits: true}) + "|" +
		NetworkDeviceLimitText(&apiv1.ListNodesResponse{DeviceLimit: 20}) + "|" +
		NetworkDeviceLimitText(&apiv1.ListNodesResponse{DeviceLimitWaits: true}); got !=
		"25 of 20 (waits)|20 ("+DeviceLimitWait+")|20|off" {
		t.Errorf("the texts of a limit that waits: %s", got)
	}
}
