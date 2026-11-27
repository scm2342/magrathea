package policy

import (
	"slices"
	"strings"
	"testing"
)

// TestGroupNamedAny (F19 of the security review of 0.11.0): Nebula reads the group "any" as each host, also a
// bootstrap certificate. A group with the name any (from an older release) matches nothing, with a warning; the
// output never has the group any or the host any in an inbound rule.
func TestGroupNamedAny(t *testing.T) {
	m := homeModel()
	m.Hosts[1].Groups = append(m.Hosts[1].Groups, "any")
	p, err := Parse("allow from group:any to device:db tcp/22\nallow from group:developers to group:any tcp/80\n")
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(p, m)
	if err != nil {
		t.Fatal(err)
	}
	for id, hc := range out.Hosts {
		for _, r := range hc.Firewall.Inbound {
			if r.Group == "any" || r.Host == "any" {
				t.Errorf("%s: inbound rule %s", id, r)
			}
		}
	}
	if !slices.ContainsFunc(out.Warnings, func(w string) bool { return strings.Contains(w, "group:any") }) {
		t.Errorf("warnings %v", out.Warnings)
	}
	// The old output (Model.LegacyAnyGroup: the FSM until all nodes have the check) is the same as before.
	m.LegacyAnyGroup = true
	if out, err = Compile(p, m); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(out.Hosts["dev_db"].Firewall.Inbound, FirewallRule{Port: "22", Proto: ProtoTCP, Group: "any"}) {
		t.Errorf("legacy: %v", out.Hosts["dev_db"].Firewall.Inbound)
	}
}

// TestOutputWithoutWildcards: a rule with the group any or the host any that the compiler did not make is an error.
func TestOutputWithoutWildcards(t *testing.T) {
	for _, r := range []FirewallRule{{Proto: ProtoAny, Port: "any", Group: "any"}, {Proto: ProtoTCP, Port: "22", Host: "any"}} {
		hc := &HostConfig{}
		hc.Firewall.Inbound = []FirewallRule{r}
		if err := checkWildcards("dev_x", hc); err == nil {
			t.Errorf("%s: no error", r)
		}
	}
}
