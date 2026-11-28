package gui

import (
	"context"
	"net/url"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func (f *fake) NewID(prefix string) (string, error) { return prefix + "_new", nil }

func (f *fake) DNSRecords(context.Context) (string, []*apiv1.DNSRecord, error) {
	return "home.internal", []*apiv1.DNSRecord{
		{Id: "dns_git", Name: "gitlab", Type: "CNAME", Value: "db.home.internal", TtlS: 300},
		{Id: "dns_db", Name: "db", Type: "A", Value: "10.87.0.40", TtlS: 60, Hides: "db"},
	}, nil
}

// TestDNSPage (release 0.16, question 157): the admin records of the zone; add and remove show the review and
// submit the operations of the CLI.
func TestDNSPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/dns", nil, nil).Body.String()
	for _, want := range []string{"Zone home.internal", "gitlab", "db.home.internal", "hides the automatic name db",
		`action="/dns"`, `/dns/dns_git/remove`} {
		if !strings.Contains(body, want) {
			t.Errorf("the DNS page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/dns", url.Values{"name": {"wiki"}, "type": {"cname"}, "value": {"web.home.internal"},
		"ttl": {"120"}}, nil))
	if op := e.f.lastOp().GetPutDnsRecord(); op.GetId() != "dns_new" || op.GetName() != "wiki" || op.GetType() != "CNAME" ||
		op.GetValue() != "web.home.internal" || op.GetTtlS() != 120 {
		t.Fatalf("add: %v", e.f.lastOp())
	}
	for _, bad := range []url.Values{
		{"name": {"x"}, "type": {"MX"}, "value": {"y"}, "ttl": {"300"}},
		{"name": {""}, "type": {"A"}, "value": {"10.0.0.1"}, "ttl": {"300"}},
		{"name": {"x"}, "type": {"A"}, "value": {"10.0.0.1"}, "ttl": {"soon"}},
	} {
		if w := e.req("POST", "/dns", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad record %v: %s", bad, w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/dns/dns_git/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetDeleteDnsRecord(); op.GetId() != "dns_git" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
}
