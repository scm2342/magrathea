package zone

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// TestWildcard (plan 59 §4, RFC 4592): a name below the parent that does not exist gets the records of the wildcard,
// also with more labels; a name with records wins; an empty non-terminal and the parent get NODATA; only the wildcard
// of the closest encloser answers; NODATA for another type; a CNAME to a covered name.
func TestWildcard(t *testing.T) {
	z := "home.internal"
	names := index(z, []Record{
		{Name: "*.apps.prod.home.internal", Type: "A", Value: "10.87.0.40", TTL: 60},
		{Name: "shop.apps.prod.home.internal", Type: "A", Value: "10.87.0.41", TTL: 60},
		{Name: "x.team.apps.prod.home.internal", Type: "A", Value: "10.87.0.42", TTL: 60},
		{Name: "go.home.internal", Type: "CNAME", Value: "wiki.apps.prod.home.internal", TTL: 60},
	})
	for _, c := range []struct {
		name  string
		qtype uint16
		want  string // the values, or the rcode
	}{
		{"wiki.apps.prod.home.internal", dns.TypeA, "10.87.0.40"},
		{"a.b.apps.prod.home.internal", dns.TypeA, "10.87.0.40"},                                                        // more labels
		{"shop.apps.prod.home.internal", dns.TypeA, "10.87.0.41"},                                                       // a name with a record wins
		{"team.apps.prod.home.internal", dns.TypeA, "NODATA"},                                                           // an empty non-terminal
		{"y.team.apps.prod.home.internal", dns.TypeA, "NXDOMAIN"},                                                       // the closest encloser team has no wildcard
		{"apps.prod.home.internal", dns.TypeA, "NODATA"},                                                                // the parent
		{"wiki.apps.prod.home.internal", dns.TypeAAAA, "NODATA"},                                                        // another type
		{"other.prod.home.internal", dns.TypeA, "NXDOMAIN"},                                                             // outside the subtree
		{"go.home.internal", dns.TypeA, "wiki.apps.prod.home.internal. owner wiki.apps.prod.home.internal. 10.87.0.40"}, // a CNAME into the wildcard: the owner is the target
		{"home.internal", dns.TypeA, "NODATA"},                                                                          // the zone
	} {
		out, rcode := answer(names, c.name, c.qtype)
		var got []string
		for _, r := range out {
			switch r := r.(type) {
			case *dns.A:
				if r.Hdr.Name != c.name+"." {
					got = append(got, "owner "+r.Hdr.Name)
				}
				got = append(got, r.A.String())
			case *dns.CNAME:
				got = append(got, r.Target)
			}
		}
		g := strings.Join(got, " ")
		switch {
		case rcode == dns.RcodeNameError:
			g = "NXDOMAIN"
		case rcode == dns.RcodeSuccess && len(out) == 0:
			g = "NODATA"
		}
		if g != c.want {
			t.Errorf("%s %s: %q, want %q", c.name, dns.TypeToString[c.qtype], g, c.want)
		}
	}
}

// TestParseWildcard: a zone view with a wildcard (A, AAAA) parses; a wildcard CNAME and a * in another place do not.
func TestParseWildcard(t *testing.T) {
	v := view()
	v.Records = append(v.Records, Record{Name: "*.apps.home.internal", Type: "A", Value: "10.87.0.40", TTL: 60})
	if _, err := Parse(v.Marshal()); err != nil {
		t.Errorf("a wildcard: %v", err)
	}
	for _, r := range []Record{
		{Name: "*.apps.home.internal", Type: "CNAME", Value: "gitlab.home.internal", TTL: 60},
		{Name: "a.*.home.internal", Type: "A", Value: "10.87.0.40", TTL: 60},
		{Name: "*", Type: "A", Value: "10.87.0.40", TTL: 60},
		{Name: "*.other.org", Type: "A", Value: "10.87.0.40", TTL: 60},
	} {
		v := view()
		v.Records = append(v.Records, r)
		if _, err := Parse(v.Marshal()); err == nil {
			t.Errorf("%s %s parses", r.Name, r.Type)
		}
	}
}
