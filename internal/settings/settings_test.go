package settings

import (
	"strings"
	"testing"
)

func TestCatalogueSorted(t *testing.T) {
	for i := 1; i < len(Catalogue); i++ {
		if Catalogue[i-1].Key >= Catalogue[i].Key {
			t.Errorf("%s before %s", Catalogue[i-1].Key, Catalogue[i].Key)
		}
	}
	for _, d := range Catalogue {
		if c, err := d.Check(d.Default); err != nil || c != d.Default {
			t.Errorf("%s: default %s: %q %v", d.Key, d.Default, c, err)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, c := range []struct{ key, in, want, err string }{
		{"dns.mode", `"full"`, `"full"`, ""},
		{"dns.mode", `"FULL"`, "", "one of split"},
		{"dns.servers", `["10.87.0.53", "::ffff:1.1.1.1", "10.87.0.53"]`, `["10.87.0.53","1.1.1.1"]`, ""},
		{"dns.servers", `["ff02::1"]`, "", "an IP address"},
		{"dns.search", `["Corp.Example.", "lab"]`, `["corp.example","lab"]`, ""},
		{"routes.excluded", `["203.0.113.0/24", "198.51.100.0/24"]`, `["198.51.100.0/24","203.0.113.0/24"]`, ""},
		{"routes.excluded", `["0.0.0.0/0"]`, "", "exit node"},
		{"routes.additional", `["10.1.0.1/24"]`, "", "canonical"},
		{"tun.mtu", `1400`, `1400`, ""},
		{"tun.mtu", `100`, "", "1280 to 9000"},
		{"exit.selection", `"eu-1"`, `"eu-1"`, ""},
		{"exit.selection", `"EU 1"`, "", "default, off"},
		{"listen.port", `4243`, `4243`, ""},
		{"listen.port", `70000`, "", "0 to 65535"},
		{"listen.advertise", `["203.0.113.7:4243", "Home.Example.org:4243"]`, `["203.0.113.7:4243","home.example.org:4243"]`, ""},
		{"listen.advertise", `["203.0.113.7"]`, "", "host:port"},
		{"listen.advertise", `["203.0.113.7:0"]`, "", "host:port"},
	} {
		got, err := Lookup(c.key).Check(c.in)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s %s: %q %v, want error %q", c.key, c.in, got, err, c.err)
			}
		} else if err != nil || got != c.want {
			t.Errorf("%s %s: %q %v, want %s", c.key, c.in, got, err, c.want)
		}
	}
	if err := Lookup("exit.mode").CheckRule(Simple); err == nil {
		t.Error("exit.mode with the rule simple")
	}
	if got := Lookup("dns.servers").Parse("10.0.0.1, 10.0.0.2"); got != `["10.0.0.1","10.0.0.2"]` {
		t.Errorf("parse: %s", got)
	}
}

// TestResolve: the layers, the rules, the priority of the profile/group layer (question 107), the conflicts.
func TestResolve(t *testing.T) {
	eff, conflicts := Resolve([]Entry{
		{Layer: LayerNetwork, Key: "dns.mode", Value: `"split"`, Rule: Locked},
		{Layer: LayerGroup, Target: "remote", Key: "dns.mode", Value: `"full"`},
		{Layer: LayerGroup, Target: "admins", Key: "dns.mode", Value: `"off"`},
		{Layer: LayerProfile, Target: "laptops", Key: "tun.mtu", Value: `1400`},
		{Layer: LayerGroup, Target: "big", Key: "tun.mtu", Value: `1500`, Priority: 5},
		{Layer: LayerDevice, Key: "log.level", Value: `"debug"`, Rule: Advanced},
		{Layer: LayerGroup, Target: "x", Key: "exit.mode", Value: `"required"`, Rule: Simple},
	})
	for key, want := range map[string]Effective{
		"dns.mode":    {Key: "dns.mode", Value: `"off"`, Rule: Locked, Source: "group:admins"}, // first group name
		"tun.mtu":     {Key: "tun.mtu", Value: `1500`, Rule: Advanced, Source: "group:big"},    // the priority
		"log.level":   {Key: "log.level", Value: `"debug"`, Rule: Advanced, Source: "device"},
		"exit.mode":   {Key: "exit.mode", Value: `"required"`, Rule: Locked, Source: "group:x"}, // admin only: locked
		"dns.servers": {Key: "dns.servers", Value: `[]`, Rule: Advanced, Source: "default"},
	} {
		if eff[key] != want {
			t.Errorf("%s = %+v, want %+v", key, eff[key], want)
		}
	}
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "dns.mode: group:remote and group:admins") {
		t.Errorf("conflicts = %q", conflicts)
	}
	// The profile wins over a group on the same priority.
	eff, _ = Resolve([]Entry{{Layer: LayerProfile, Target: "p", Key: "tun.mtu", Value: `1400`},
		{Layer: LayerGroup, Target: "a", Key: "tun.mtu", Value: `1500`}})
	if eff["tun.mtu"].Source != "profile:p" {
		t.Errorf("profile and group: %+v", eff["tun.mtu"])
	}
	if !eff["log.level"].Applies(false) || eff["tun.mtu"].Applies(false) || !eff["tun.mtu"].Applies(true) {
		t.Error("Applies")
	}
}

// TestCatalogueChoicesOrCheck: each key has a check or a fixed set of values, not both; the default is a choice.
func TestCatalogueChoicesOrCheck(t *testing.T) {
	for _, d := range Catalogue {
		if (d.check == nil) == (len(d.Choices) == 0) {
			t.Errorf("%s: a check or choices, exactly one", d.Key)
		}
		if _, err := d.Check(d.Default); err != nil {
			t.Errorf("%s: the default: %v", d.Key, err)
		}
	}
}
