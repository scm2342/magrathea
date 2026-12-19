package policy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseExamples(t *testing.T) {
	p, err := Parse(`# examples of plans/17
allow from group:developers to group:staging tcp/22,443
allow from user:alice to device:nas any   # comment
allow from any to group:lighthouses icmp

allow from group:ops , group:sre to group:db tcp/5432, udp/53, icmp
allow from any to any tcp/8000-8100,9000,udp/1
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{
		{Line: 2, From: []Selector{{KindGroup, "developers"}}, To: []Selector{{KindGroup, "staging"}},
			Ports: []PortItem{{ProtoTCP, 22, 22}, {ProtoTCP, 443, 443}}},
		{Line: 3, From: []Selector{{KindUser, "alice"}}, To: []Selector{{KindDevice, "nas"}}, Ports: []PortItem{{Proto: ProtoAny}}},
		{Line: 4, From: []Selector{{Kind: KindAny}}, To: []Selector{{KindGroup, "lighthouses"}}, Ports: []PortItem{{Proto: ProtoICMP}}},
		{Line: 6, From: []Selector{{KindGroup, "ops"}, {KindGroup, "sre"}}, To: []Selector{{KindGroup, "db"}},
			Ports: []PortItem{{ProtoTCP, 5432, 5432}, {ProtoUDP, 53, 53}, {Proto: ProtoICMP}}},
		{Line: 7, From: []Selector{{Kind: KindAny}}, To: []Selector{{Kind: KindAny}},
			Ports: []PortItem{{ProtoTCP, 8000, 8100}, {ProtoTCP, 9000, 9000}, {ProtoUDP, 1, 1}}},
	}
	if !reflect.DeepEqual(p.Rules, want) {
		t.Errorf("got  %+v\nwant %+v", p.Rules, want)
	}
	if got := want[4].Ports[0].Range(); got != "8000-8100" {
		t.Errorf("Range = %q", got)
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"allow group:a to group:b any":               "expected: allow from",
		"deny from group:a to group:b any":           "expected: allow from",
		"allow from group:a to group:b":              "expected: allow from",
		"allow from group:a to group:b tcp/22 extra": "expected: allow from",
		"allow from group:A to group:b any":          "not a DNS label",
		"allow from group:mg:member to group:b any":  "not a DNS label",
		"allow from group:u:alice to group:b any":    "not a DNS label",
		"allow from host:x to group:b any":           "unknown kind",
		"allow from exit:eu-1 to group:a any":        "only permitted after to",
		"allow from route:office to group:a any":     "only permitted after to",
		"allow from exit:x to group:b any":           "only permitted after to",
		"allow from tag:x to group:b any":            "not available in this version",
		"allow from group to group:b any":            "expected any or kind:name",
		"allow from group:a,,group:c to group:b any": "expected any or kind:name",
		"allow from group:a to group:b 22":           "needs a tcp or udp item before it",
		"allow from group:a to group:b icmp,22":      "needs a tcp or udp item before it",
		"allow from group:a to group:b sctp/9":       "protocol must be tcp or udp",
		"allow from group:a to group:b tcp/0":        "outside 1-65535",
		"allow from group:a to group:b tcp/65536":    "outside 1-65535",
		"allow from group:a to group:b tcp/30-20":    "is empty",
		"allow from group:a to group:b tcp/022":      "not a port number",
		"allow from group:a to group:b tcp/+22":      "not a port number",
		"allow from group:a to group:b tcp/":         "not a port number",
		"allow from group:a to group:b tcp/1-2-3":    "not a port number",
		"allow from group:a to group:b any,tcp/1-":   "not a port number",
	}
	for line, want := range cases {
		_, err := Parse("# first line\n" + line + "\n")
		var errs Errors
		if !errors.As(err, &errs) || len(errs) != 1 || errs[0].Line != 2 || !strings.Contains(errs[0].Msg, want) {
			t.Errorf("%q: err = %v, want line 2 %q", line, err, want)
		}
	}
}

func TestParseAllErrorsAndLimits(t *testing.T) {
	_, err := Parse("bad\nallow from any to any any\nbad too\n")
	var errs Errors
	if !errors.As(err, &errs) || len(errs) != 2 || errs[0].Line != 1 || errs[1].Line != 3 {
		t.Errorf("err = %v", err)
	}
	if _, err := Parse(strings.Repeat("#", MaxText+1)); err == nil {
		t.Error("text over the limit accepted")
	}
	if _, err := Parse(strings.Repeat("allow from any to any icmp\n", MaxRules+1)); err == nil {
		t.Error("rules over the limit accepted")
	}
	if p, err := Parse(strings.Repeat("allow from any to any icmp\n", MaxRules)); err != nil || len(p.Rules) != MaxRules {
		t.Errorf("rules at the limit: %v", err)
	}
	if p, err := Parse(""); err != nil || len(p.Rules) != 0 {
		t.Errorf("empty policy: %v", err)
	}
	if _, err := Parse("allow from any to any icmp\r\n"); err != nil {
		t.Errorf("CRLF: %v", err)
	}
}

func TestCheck(t *testing.T) {
	p, err := Parse("allow from group:a, user:alice to device:nas, group:zz any\nallow from user:bob to any icmp\n")
	if err != nil {
		t.Fatal(err)
	}
	n := Names{Groups: map[string]bool{"a": true}, Users: map[string]bool{"alice": true}, Devices: map[string]bool{"nas": true}}
	var errs Errors
	if err := p.Check(n); !errors.As(err, &errs) || len(errs) != 2 ||
		errs[0].Msg != "group:zz does not exist" || errs[1].Line != 2 {
		t.Errorf("Check = %v", err)
	}
	n.Groups["zz"], n.Users["bob"] = true, true
	if err := p.Check(n); err != nil {
		t.Errorf("Check = %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("allow from group:developers to group:staging tcp/22,443\n")
	f.Add("allow from user:alice to device:nas any # x\n\nallow from any to any icmp, tcp/1-2, 3")
	f.Fuzz(func(t *testing.T, text string) {
		p, err := Parse(text)
		if err != nil {
			return
		}
		for _, r := range p.Rules {
			if len(r.From) == 0 || len(r.To) == 0 || len(r.Ports) == 0 {
				t.Fatalf("empty list in %+v", r)
			}
			for _, port := range r.Ports {
				if (port.Proto == ProtoTCP || port.Proto == ProtoUDP) && (port.From == 0 || port.From > port.To) {
					t.Fatalf("bad range %+v", port)
				}
			}
		}
	})
}

// TestServiceDevice: the device of a Kubernetes Service (three labels) is only a destination (plan 56 §11.1).
func TestServiceDevice(t *testing.T) {
	p, err := Parse("allow from any to device:gitlab.tools.prod tcp/443\n")
	if err != nil || !p.UsesServiceDevice() {
		t.Fatalf("parse: %v", err)
	}
	for _, bad := range []string{"allow from device:gitlab.tools.prod to any tcp/22\n",
		"allow from device:a.b to any tcp/1\n", "allow from any to device:a.b.c.d tcp/1\n",
		"allow from any to device:a..b tcp/1\n", "allow from any to group:a.b.c tcp/1\n"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if p, _ := Parse("allow from any to device:laptop tcp/22\n"); p.UsesServiceDevice() {
		t.Error("a device name without dots is a Service device")
	}
	// The identity of a service of a device of a profile (plan 61 §6): two labels, only a destination.
	if p, err := Parse("allow from any to device:gitlab.web1 tcp/443\n"); err != nil || p.UsesServiceDevice() {
		t.Errorf("a service identity: %v", err)
	}
}
