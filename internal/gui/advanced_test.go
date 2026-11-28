package gui

import (
	"context"
	"net/url"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func (f *fake) Nodes(context.Context) (*apiv1.ListNodesResponse, error) {
	return &apiv1.ListNodesResponse{OfflineRoot: f.offlineRoot, VoterManagement: "manual", VoterTarget: 3,
		MaxReplicaStalenessMs: 0, Warnings: []string{"2 voters: no fault tolerance"},
		Recommendation: &apiv1.VoterRecommendation{Promote: "n2"},
		Nodes: []*apiv1.ServerNode{
			{Id: "nod_n1", Name: "n1", Role: "voter", Raft: "voter", Leader: true, Version: "0.16.0", Credentials: true},
			{Id: "nod_n2", Name: "n2", Role: "nonvoter", Raft: "nonvoter", Version: "0.16.0"},
		}}, nil
}

func (f *fake) AddNodeOp(_ context.Context, text, role string, root sign.Signer) (proto.Message, error) {
	f.record("add node " + role)
	return &raftv1.AddNode{Role: role}, nil
}

func (f *fake) SetNodeRoleOp(_ context.Context, name, role string, root sign.Signer) (proto.Message, error) {
	return &raftv1.SetNodeRole{NodeId: "nod_" + name, Role: role}, nil
}

func (f *fake) RemoveNodeOp(_ context.Context, name string, root sign.Signer) (proto.Message, error) {
	return &raftv1.RemoveNode{NodeId: "nod_" + name}, nil
}

func (f *fake) SetConfigAgreementOp(_ context.Context, on bool, root sign.Signer) (proto.Message, error) {
	return &raftv1.SetConfigAgreement{Enabled: on}, nil
}

func (f *fake) Features(context.Context) (*apiv1.ListFeaturesResponse, error) {
	return &apiv1.ListFeaturesResponse{QuotaPercent: 90, GraceMs: 864000000, ActiveDevices: 4,
		NodeFeatures: []*apiv1.NodeFeature{{Name: "op/60", LackingNodes: []string{"n2 (0.15.0)"}}},
		DeviceFeatures: []*apiv1.DeviceFeatureState{{Name: "device/test", Phase: "notice", DevicesWith: 3,
			DeadlineMs: 1, LackingDevices: []string{"phone"}}}}, nil
}

// TestAdvancedPage (release 0.16, step 2): the server nodes, the cluster, the authentication and the device
// features; each form shows the review with the operation of the CLI; with an offline root, the command of the CLI.
func TestAdvancedPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, want := range []string{"These changes affect the whole network", "n1 (leader)", "2 voters: no fault tolerance",
		"make n2 a voter", "Waits for server nodes: op/60 (lacking: n2 (0.15.0))", "device/test", "3 of 4", "Lacking: phone",
		`name="method-password" checked`, `value="budget"`, `value="10d"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the advanced page has no %q", want)
		}
	}
	check := func(form url.Values, path string, ok func(*raftv1.Operation) bool) {
		t.Helper()
		e.apply(e.req("POST", path, form, nil))
		if !ok(e.f.lastOp()) {
			t.Errorf("%s %v: %v", path, form, e.f.lastOp())
		}
	}
	check(url.Values{}, "/advanced/nodes/nod_n2/promote", func(o *raftv1.Operation) bool {
		return o.GetSetNodeRole().GetRole() == "voter" && o.GetSetNodeRole().GetNodeId() == "nod_n2"
	})
	check(url.Values{}, "/advanced/nodes/nod_n2/remove", func(o *raftv1.Operation) bool { return o.GetRemoveNode().GetNodeId() == "nod_n2" })
	check(url.Values{"on": {"on"}}, "/advanced/nodes/nod_n2/relay", func(o *raftv1.Operation) bool { return o.GetSetNodeRelay().GetRelay() })
	check(url.Values{"on": {"off"}}, "/advanced/nodes/nod_n1/credentials", func(o *raftv1.Operation) bool {
		return o.GetSetNodeCredentials() != nil && !o.GetSetNodeCredentials().GetCredentials()
	})
	check(url.Values{}, "/advanced/nodes/nod_n1/keys", func(o *raftv1.Operation) bool { return o.GetRequestNodeKeys().GetNodeId() == "nod_n1" })
	check(url.Values{"request": {"MGN1:ABC"}, "role": {"auto"}}, "/advanced/nodes", func(o *raftv1.Operation) bool {
		return o.GetAddNode() != nil && e.f.called("add node ")
	})
	check(url.Values{"management": {"automatic"}, "target": {"5"}, "staleness": {"48h"}, "otlp": {"off"}}, "/advanced/cluster",
		func(o *raftv1.Operation) bool {
			return o.GetSetTelemetryExport() != nil && o.GetSetTelemetryExport().GetOtlpEndpoint() == ""
		})
	if n := len(e.f.ops); e.f.ops[n-3].GetSetVoterSettings().GetTarget() != 5 || e.f.ops[n-2].GetSetReplicaStaleness().GetMaxStalenessMs() != 48*3600_000 {
		t.Errorf("cluster settings: %v", e.f.ops[n-3:])
	}
	check(url.Values{"on": {"on"}}, "/advanced/cluster/routing", func(o *raftv1.Operation) bool { return o.GetSetNodeRouting().GetEnabled() })
	check(url.Values{"on": {"off"}}, "/advanced/cluster/agreement", func(o *raftv1.Operation) bool {
		return o.GetSetConfigAgreement() != nil && !o.GetSetConfigAgreement().GetEnabled()
	})
	check(url.Values{}, "/advanced/cluster/recommendation", func(o *raftv1.Operation) bool { return o.GetSetNodeRole().GetNodeId() == "nod_n2" })
	check(url.Values{"method-password": {"on"}, "method-totp": {"on"}, "method-webauthn": {"on"}, "stepup": {"webauthn"}},
		"/advanced/auth", func(o *raftv1.Operation) bool { return o.GetSetStepUpCritical().GetPolicy() == "webauthn" })
	check(url.Values{"quota": {"80"}, "grace": {"14d"}}, "/advanced/features", func(o *raftv1.Operation) bool {
		return o.GetSetDeviceFeatureSettings().GetQuotaPercent() == 80 && o.GetSetDeviceFeatureSettings().GetGraceMs() == 14*86400000
	})
	check(url.Values{"name": {"device/test"}}, "/advanced/features/hold", func(o *raftv1.Operation) bool {
		return o.GetHoldDeviceFeature().GetHold() && o.GetHoldDeviceFeature().GetFeature() == "device/test"
	})
	check(url.Values{"name": {"device/test"}}, "/advanced/features/enable", func(o *raftv1.Operation) bool {
		return o.GetEnableDeviceFeature().GetFeature() == "device/test"
	})
	for path, form := range map[string]url.Values{
		"/advanced/nodes":    {"request": {"hello"}},
		"/advanced/cluster":  {"management": {"manual"}, "target": {"4"}, "staleness": {"budget"}},
		"/advanced/features": {"quota": {"30"}, "grace": {"10d"}},
		"/advanced/auth":     {"method-password": {"on"}, "method-totp": {"on"}, "method-recovery": {"on"}, "method-webauthn": {"on"}, "stepup": {"any"}},
	} {
		if w := e.req("POST", path, form, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
			t.Errorf("%s %v: a review", path, form)
		}
	}
	// An offline root: the command of the CLI, no review.
	e.f.offlineRoot = true
	for _, path := range []string{"/advanced/nodes/nod_n2/promote", "/advanced/nodes/nod_n2/remove", "/advanced/cluster/agreement"} {
		w := e.req("POST", path, url.Values{"on": {"on"}}, nil)
		if loc := w.Header().Get("Location"); strings.HasPrefix(loc, "/review/") || !strings.Contains(loc, "root-key") {
			t.Errorf("%s with an offline root: %s", path, loc)
		}
	}
}
