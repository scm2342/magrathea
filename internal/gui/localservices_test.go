package gui

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"google.golang.org/protobuf/proto"
)

func (f *fake) LocalServices(context.Context) (*localv1.ListServicesResponse, error) {
	return &localv1.ListServicesResponse{
		Services: []*localv1.LocalService{{Name: "dev", CertName: "dev.laptop.alice", Ip4: "10.87.0.9", State: "ready",
			Ports: []*localv1.LocalServicePort{{Port: 3000, Backend: "127.0.0.1:3000"},
				{Port: 3001, Backend: "signed:127.0.0.1:3001", Signed: true, SignedState: "waits: statement"},
				{Port: 3002, Backend: "unix:/run/dev/s.sock", Unix: true, OwnerUid: 1000}},
			SignedService: "dev.laptop.alice", IdentityName: "dev.laptop.alice"}},
		NetworkFingerprint: "ab12cd", IdentityChain: "/var/lib/magrathea-identity/chain",
		Published: []*localv1.PublishedService{{Name: "dev", Ports: []uint32{3000}, Own: true, State: "active"},
			{Name: "<b>old</b>", Ports: []uint32{8080}, Groups: []string{"team"}, State: "stopped"}},
		Allow: &localv1.ServiceAllow{Ports: []*localv1.PortRange{{From: 3000, To: 3999}}, Own: true,
			UntilMs: f.now().Add(48 * time.Hour).UnixMilli()},
	}, nil
}

func (f *fake) LocalServiceCall(_ context.Context, req proto.Message) (proto.Message, error) {
	// A stable text (prototext and protojson add random spaces).
	rec := "service " + string(req.ProtoReflect().Descriptor().Name())
	switch m := req.(type) {
	case *localv1.PublishServiceRequest:
		rec += fmt.Sprintf(" %s %v %v %v %v %d", m.GetName(), m.GetPorts(), m.GetGroups(), m.GetBackends(), m.GetOwn(),
			m.GetLifetimeMs())
	case *localv1.StopServiceRequest:
		rec += " " + m.GetName()
	case *localv1.StartServiceRequest:
		rec += fmt.Sprintf(" %s %d", m.GetName(), m.GetLifetimeMs())
	case *localv1.RemoveServiceRequest:
		rec += " " + m.GetName()
	case *localv1.SetServiceBackendRequest:
		rec += fmt.Sprintf(" %s %d %s", m.GetName(), m.GetPort(), m.GetBackend())
	case *localv1.SetServiceAllowRequest:
		rec += fmt.Sprintf(" clear=%v", m.GetClear())
		if a := m.GetAllow(); a != nil {
			rec += fmt.Sprintf(" %d-%d own=%v %v %d", a.GetPorts()[0].GetFrom(), a.GetPorts()[0].GetTo(), a.GetOwn(),
				a.GetGroups(), a.GetUntilMs())
		}
	}
	f.record(rec)
	switch req.(type) {
	case *localv1.PublishServiceRequest:
		return &localv1.PublishServiceResponse{State: "pending"}, nil
	case *localv1.StopAllServicesRequest:
		return &localv1.StopAllServicesResponse{Stopped: []string{"dev"}}, nil
	}
	return nil, nil
}

// TestLocalServicesPage (plan 61 §8): the page shows the services of this device, the published ones and the
// pre-approval (as text, no HTML); each form sends its call to the agent with the values of the form.
func TestLocalServicesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	if body := e.req("GET", "/device", nil, nil).Body.String(); !strings.Contains(body, `href="/device/services"`) {
		t.Error("This device has no link to the services")
	}
	body := e.req("GET", "/device/services", nil, nil).Body.String()
	for _, want := range []string{"dev.laptop.alice", "10.87.0.9", "&lt;b&gt;old&lt;/b&gt;", "ports 3000-3999, audience own",
		"signed identity: waits: statement", "ab12cd", "/var/lib/magrathea-identity/chain", "<code>127.0.0.1:3001</code>",
		`value="stop"`, `value="start"`, "Stop all services",
		// Plan 74 step d: the values of a unix socket too.
		"<code>unix:/run/dev/s.sock</code> (port 3002: the sender is the user <code>magrathea-services</code>)"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	if strings.Contains(body, "<b>old") {
		t.Error("the name of a service as HTML")
	}
	for _, c := range []struct {
		form url.Values
		call string
	}{
		{url.Values{"action": {"publish"}, "name": {"api"}, "ports": {"8080=127.0.0.1:9000"}, "to": {"own,team"},
			"for": {"8h"}}, "service PublishServiceRequest api [8080] [team] map[8080:127.0.0.1:9000] true 28800000"},
		{url.Values{"action": {"stop"}, "name": {"dev"}}, "service StopServiceRequest dev"},
		{url.Values{"action": {"start"}, "name": {"dev"}, "for": {"2d"}}, "service StartServiceRequest dev 172800000"},
		{url.Values{"action": {"remove"}, "name": {"dev"}}, "service RemoveServiceRequest dev"},
		{url.Values{"action": {"backend"}, "name": {"dev"}, "port": {"3000"}, "backend": {"127.0.0.1:3001"}},
			"service SetServiceBackendRequest dev 3000 127.0.0.1:3001"},
		{url.Values{"action": {"clear-allow"}}, "service SetServiceAllowRequest clear=true"},
		{url.Values{"action": {"stop-all"}}, "service StopAllServicesRequest"},
		{url.Values{"action": {"allow"}, "ports": {"3000-3999"}, "to": {"own"}, "until": {"7d"}},
			fmt.Sprintf("service SetServiceAllowRequest clear=false 3000-3999 own=true [] %d",
				e.f.now().Add(7*24*time.Hour).UnixMilli())},
	} {
		e.req("POST", "/device/services", c.form, nil)
		if !e.f.called(c.call) {
			t.Errorf("no call %q in %q", c.call, e.f.calls)
		}
	}
	// S-480 (SR-2026-12-22): a unix socket backend gets the note of the CLI on the check of the uid.
	loc := e.req("POST", "/device/services", url.Values{"action": {"backend"}, "name": {"dev"}, "port": {"3000"},
		"backend": {"unix:/run/x/magrathea.sock"}}, nil).Header().Get("Location")
	if note, _ := url.QueryUnescape(loc); !strings.Contains(note, "magrathea-services") ||
		!strings.Contains(note, "recorded owner") {
		t.Errorf("no note on the check of the uid: %s", note)
	}
	if body := e.req("GET", "/device/services", nil, nil).Body.String(); !strings.Contains(body, "magrathea-services") {
		t.Error("the page does not name the check of the uid for a unix socket backend")
	}
	n := len(e.f.calls)
	for _, bad := range []url.Values{{"action": {"publish"}, "name": {"api"}, "ports": {"8080"}},
		{"action": {"allow"}, "ports": {"1-65535"}, "to": {"own"}, "until": {"7d"}}, // all ports: the agent refuses
		{"action": {"allow"}, "ports": {"3000"}, "to": {"own"}, "until": {"tomorrow"}}} {
		e.req("POST", "/device/services", bad, nil)
	}
	if got := len(e.f.calls) - n; got != 1 { // only the request with all ports reaches the agent
		t.Errorf("the refused forms made %d calls: %q", got, e.f.calls[n:])
	}
}
