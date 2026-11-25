package policy

import (
	"net/netip"
	"slices"
	"testing"
)

// TestPublicRanges: the ranges cover all of IPv4 except the excluded ones, without overlaps, and 2000::/3.
func TestPublicRanges(t *testing.T) {
	rs := PublicRanges()
	if rs[len(rs)-1] != netip.MustParsePrefix("2000::/3") {
		t.Errorf("last range %s", rs[len(rs)-1])
	}
	v4 := rs[:len(rs)-1]
	var size uint64
	for i, p := range v4 {
		size += 1 << (32 - p.Bits())
		for _, q := range v4[i+1:] {
			if p.Overlaps(q) {
				t.Errorf("%s overlaps %s", p, q)
			}
		}
		for _, e := range notPublic4 {
			if p.Overlaps(e) {
				t.Errorf("%s overlaps the excluded %s", p, e)
			}
		}
	}
	var excluded uint64
	for _, e := range notPublic4 {
		excluded += 1 << (32 - e.Bits())
	}
	if size+excluded != 1<<32 {
		t.Errorf("public %d + excluded %d != 2^32", size, excluded)
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "203.0.113.5", "223.255.255.255"} {
		if !slices.ContainsFunc(v4, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(a)) }) {
			t.Errorf("%s is not public", a)
		}
	}
	t.Logf("%d IPv4 ranges", len(v4))
}

func exitModel() *Model {
	m := routeModel()
	m.Exits = []Exit{{Name: "eu-1", HostID: "dev_gw1"}, {Name: "off", HostID: "dev_gw3"}}
	return m
}

// TestExitRules: an exit: rule gives the public ranges on the exit node (local_cidr), never its private networks;
// the sources can use the exit node.
func TestExitRules(t *testing.T) {
	out := compileText(t, "allow from group:developers to exit:eu-1 any\nallow from any to exit:off any\nallow from any to exit:gone any\n", exitModel())
	in := out.Hosts["dev_gw1"].Firewall.Inbound
	if len(in) != len(PublicRanges()) {
		t.Fatalf("%d rules on the exit node, want %d", len(in), len(PublicRanges()))
	}
	for _, r := range in {
		p := netip.MustParsePrefix(r.LocalCIDR)
		if r.Group != "developers" || p.Overlaps(netip.MustParsePrefix("192.168.0.0/16")) ||
			p.Overlaps(netip.MustParsePrefix("169.254.169.254/32")) {
			t.Errorf("rule %v", r)
		}
	}
	if got := out.ExitUses["dev_laptop"]; !slices.Equal(got, []string{"eu-1"}) {
		t.Errorf("laptop exit uses = %v", got)
	}
	if got := out.ExitUses["dev_gw1"]; len(got) != 0 {
		t.Errorf("the exit node uses itself: %v", got)
	}
	if out.Hosts["dev_laptop"].Tun != nil {
		t.Error("the compiler makes the route of an exit node (the agent of the device does)")
	}
	want := []string{
		"line 2: exit node off has no operational certificate",
		"line 3: exit node gone does not exist; the rule does not apply to it",
	}
	if !slices.Equal(out.Warnings, want) {
		t.Errorf("warnings = %q", out.Warnings)
	}
}
