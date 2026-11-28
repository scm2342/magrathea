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

func (f *fake) Routes(context.Context) ([]*apiv1.Route, error) {
	return []*apiv1.Route{{Id: "rte_office", Name: "office", Cidrs: []string{"192.168.2.0/24"},
		Gateways: []*apiv1.RouteGatewayInfo{{DeviceId: "dev_laptop", DeviceName: "laptop", Weight: 2, State: "active"}}}}, nil
}

// TestRoutesPage (release 0.16): the routes with their gateways; add, change (the gateways of the form are the
// complete list; a server node as a gateway) and remove.
func TestRoutesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/routes", nil, nil).Body.String()
	for _, want := range []string{"office", "192.168.2.0/24", "laptop (weight 2, active)", `value="laptop:2"`,
		`<datalist id="hosts">`, `/routes/rte_office/remove`} {
		if !strings.Contains(body, want) {
			t.Errorf("the routes page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/routes", url.Values{"name": {"lab"}, "cidrs": {"10.1.0.0/16, 10.2.0.0/16"},
		"gateways": {"n1, laptop:3"}, "routed": {"on"}}, nil))
	op := e.f.lastOp().GetPutRoute()
	if op.GetId() != "rte_new" || op.GetName() != "lab" || strings.Join(op.GetCidrs(), " ") != "10.1.0.0/16 10.2.0.0/16" ||
		!op.GetRouted() || op.GetSiteConnections() || len(op.GetGateways()) != 2 || op.GetGateways()[0].GetNodeId() != "nod_n1" ||
		op.GetGateways()[1].GetDeviceId() != "dev_laptop" || op.GetGateways()[1].GetWeight() != 3 {
		t.Fatalf("add: %v", op)
	}
	e.apply(e.req("POST", "/routes", url.Values{"name": {"office"}, "cidrs": {"192.168.2.0/24"}, "gateways": {""},
		"site": {"on"}}, nil))
	if op := e.f.lastOp().GetPutRoute(); op.GetId() != "rte_office" || len(op.GetGateways()) != 0 || !op.GetSiteConnections() {
		t.Fatalf("change: %v", op)
	}
	for _, bad := range []url.Values{{"name": {"x"}, "cidrs": {""}}, {"name": {"x"}, "cidrs": {"10.0.0.0/8"}, "gateways": {"nope"}},
		{"name": {"x"}, "cidrs": {"10.0.0.0/8"}, "gateways": {"laptop:0"}}} {
		if w := e.req("POST", "/routes", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad route %v: %s", bad, w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/routes/rte_office/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetDeleteRoute(); op.GetId() != "rte_office" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
}
