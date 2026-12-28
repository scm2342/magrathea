package mcp

import (
	"context"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// DeviceServices of the fake (plan 61): the service gitlab of an admin on db, and the service wiki that db requested
// and that waits.
func (f *fake) DeviceServices(context.Context, bool) (*apiv1.ListDeviceServicesResponse, error) {
	offers := []*apiv1.ServiceOfferInfo{{TargetKind: "profile", TargetId: "prf_1", TargetName: "servers", Max: 3, Approval: "admin",
		LifetimeMs: 3_600_000, ZoneNames: []string{"web*"}}}
	if f.offers != nil {
		offers = f.offers
	}
	return &apiv1.ListDeviceServicesResponse{Mode: "profiles",
		Offers: offers,
		Services: []*apiv1.DeviceServiceInfo{
			{Id: "dsv_git", Name: "gitlab", Source: "admin", State: "active", Ports: []uint32{443},
				Identities: []*apiv1.ServiceIdentityInfo{{Name: "gitlab.db.home.internal", HostName: "db", Ip4: "10.87.0.40",
					Key: true, SigningKey: true, Capable: true, Runs: true, HostState: "active"}}},
			{Id: "dsv_wiki", Name: "wiki", Source: "device", State: "pending", Ports: []uint32{8443},
				GroupIds: []string{"grp_family"}, ZoneNames: []string{"wiki"},
				Identities: []*apiv1.ServiceIdentityInfo{{Name: "wiki.db.home.internal", HostName: "db"}}},
		}}, f.auth()
}

// TestServices (plan 61 §10): the read list_services and the proposals of the gate, a service of an admin, an offer,
// the removal and the approval (with the content of the view).
func TestServices(t *testing.T) {
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	out, isErr := cs.call(t, "list_services", nil)
	if isErr {
		t.Fatal(out)
	}
	for _, w := range []string{`"gate":"profiles"`, `"target":"profile servers"`, `"lifetime":"1h0m0s"`,
		`"name":"gitlab.db.home.internal"`, `"runs":true`, `"signing_key":true`, `"summary":"pending (waits for an approver)"`} {
		if !strings.Contains(out, w) {
			t.Errorf("list_services: no %s in %s", w, out)
		}
	}
	runCases(t, f, cs, []toolCase{
		{"propose_service_gate", map[string]any{"mode": "profiles"}, `"setDeviceServices":{"mode":"profiles"}`},
		{"propose_service_put", map[string]any{"name": "gitlab", "hosts": []string{"db"}, "ports": []uint32{443, 22}},
			`"putService":{"id":"dsv_git","name":"gitlab","hostIds":["dev_2"],"ports":[22,443]}`},
		{"propose_service_put", map[string]any{"name": "mail", "hosts": []string{"db"}, "ports": []uint32{25}},
			`"putService":{"id":"dsv_1","name":"mail","hostIds":["dev_2"],"ports":[25]}`},
		{"propose_service_put", map[string]any{"name": "mail", "hosts": []string{"n1"}, "ports": []uint32{25}}, ""},
		{"propose_service_put", map[string]any{"name": "mail", "hosts": []string{"db"}, "ports": []uint32{25},
			"groups": []string{"nope"}}, ""},
		{"propose_service_remove", map[string]any{"service": "gitlab"}, `"removeService":{"id":"dsv_git"}`},
		{"propose_service_remove", map[string]any{"service": "nope"}, ""},
		{"propose_service_approve", map[string]any{"service": "wiki.db"},
			`"approveService":{"id":"dsv_wiki","ports":[8443],"groups":["grp_family"],"zoneNames":["wiki"]}`},
		{"propose_service_approve", map[string]any{"service": "gitlab"}, ""},
		{"propose_service_offer", map[string]any{"profile": "servers", "zone_names": []string{"wiki", "web*"},
			"lifetime_hours": 8},
			`"putServiceOffer":{"targetKind":"profile","targetId":"prf_1","max":3,"lifetimeMs":"28800000","approval":"admin","zoneNames":["web*","wiki"]}`},
		{"propose_service_offer", map[string]any{"profile": "servers", "clear": true},
			`"putServiceOffer":{"targetKind":"profile","targetId":"prf_1","clear":true}`},
		{"propose_service_offer", map[string]any{"profile": "servers", "group": "family"}, ""},
	})
}

// TestServiceOfferKeepsFields (S-454): propose_service_offer changes only the given fields of an existing offer; a
// new offer gets the defaults of question 518 (5 services for a profile, 3 with 8 hours for a group).
func TestServiceOfferKeepsFields(t *testing.T) {
	f := &fake{groups: []*apiv1.Group{{Id: "grp_a", Name: "a"}, {Id: "grp_b", Name: "b"}, {Id: "grp_staff", Name: "staff"}},
		offers: []*apiv1.ServiceOfferInfo{{TargetKind: "profile", TargetId: "prf_1", TargetName: "servers",
			Groups: []string{"a"}, Max: 7, LifetimeMs: 30 * 86_400_000, Approval: "none", ZoneNames: []string{"wiki"}}}}
	cs := session{connect2(t, f, Options{})}
	runCases(t, f, cs, []toolCase{
		{"propose_service_offer", map[string]any{"profile": "servers", "groups": []string{"b"}},
			`"putServiceOffer":{"targetKind":"profile","targetId":"prf_1","groups":["grp_b"],"max":7,"lifetimeMs":"2592000000","approval":"none","zoneNames":["wiki"]}`},
		{"propose_service_offer", map[string]any{"profile": "servers", "max": 4, "groups": []string{},
			"lifetime_hours": 0, "zone_names": []string{}},
			`"putServiceOffer":{"targetKind":"profile","targetId":"prf_1","max":4,"approval":"none"}`},
		{"propose_service_offer", map[string]any{"group": "staff", "own": true},
			`"putServiceOffer":{"targetKind":"group","targetId":"grp_staff","own":true,"max":3,"lifetimeMs":"28800000","approval":"admin"}`},
	})
	f.offers = []*apiv1.ServiceOfferInfo{}
	runCases(t, f, cs, []toolCase{{"propose_service_offer", map[string]any{"profile": "servers", "groups": []string{"a"}},
		`"putServiceOffer":{"targetKind":"profile","targetId":"prf_1","groups":["grp_a"],"max":5,"approval":"admin"}`}})
}
