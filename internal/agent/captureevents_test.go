package agent

import "testing"

// TestIfaceEvents (plan 75 step d): an added, a removed and a changed interface give one event each; no change gives
// none.
func TestIfaceEvents(t *testing.T) {
	before := map[string]ifaceInfo{
		"eth0":  {Up: true, Flags: "up", MTU: 1500, Addrs: []string{"192.168.1.5/24"}},
		"wlan0": {Up: true, Flags: "up", MTU: 1500},
		"lo":    {Up: true, Flags: "up|loopback", MTU: 65536, Addrs: []string{"127.0.0.1/8"}},
	}
	after := map[string]ifaceInfo{
		"eth0":  {Up: false, Flags: "", MTU: 1500},
		"lo":    before["lo"],
		"wwan0": {Up: true, Flags: "up", MTU: 1400, Addrs: []string{"10.20.30.40/32"}},
	}
	ev := ifaceEvents(before, after)
	got := ""
	for _, e := range ev {
		got += e.Event + ":" + e.Interface + " "
	}
	if got != "interface-changed:eth0 interface-removed:wlan0 interface-added:wwan0 " {
		t.Fatalf("events %q", got)
	}
	if len(ifaceEvents(after, after)) != 0 {
		t.Fatal("events without a change")
	}
	if len(interfaces()) == 0 {
		t.Fatal("no interfaces of the host")
	}
}
