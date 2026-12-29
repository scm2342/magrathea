package zone

import (
	"testing"

	"github.com/miekg/dns"
)

// TestRotate (plan 73 DR-11): a name with more addresses (the shared name of a workload class) gets them in another
// order in each answer (round robin), after a CNAME of the chain.
func TestRotate(t *testing.T) {
	z := "home.internal"
	names := index(z, []Record{
		{Name: "app.home.internal", Type: "A", Value: "10.87.0.40", TTL: 60},
		{Name: "app.home.internal", Type: "A", Value: "10.87.0.41", TTL: 60},
		{Name: "app.home.internal", Type: "A", Value: "10.87.0.42", TTL: 60},
		{Name: "go.home.internal", Type: "CNAME", Value: "app.home.internal", TTL: 60},
	})
	for _, name := range []string{"app.home.internal.", "go.home.internal."} {
		firsts := map[string]bool{}
		for range 3 {
			req := new(dns.Msg)
			req.SetQuestion(name, dns.TypeA)
			m := respond(req, z, names, nil, true)
			var addrs []string
			for _, r := range m.Answer {
				if a, ok := r.(*dns.A); ok {
					addrs = append(addrs, a.A.String())
				}
			}
			if len(addrs) != 3 {
				t.Fatalf("%s: the answer %v", name, m.Answer)
			}
			if _, ok := m.Answer[0].(*dns.CNAME); name == "go.home.internal." && !ok {
				t.Errorf("%s: the CNAME is not first: %v", name, m.Answer)
			}
			firsts[addrs[0]] = true
		}
		if len(firsts) != 3 {
			t.Errorf("%s: no rotation: the first addresses %v", name, firsts)
		}
	}
}
