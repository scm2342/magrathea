package gui

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

func (f *fake) Nodes(context.Context) (*apiv1.ListNodesResponse, error) {
	return &apiv1.ListNodesResponse{OfflineRoot: f.offlineRoot, VoterManagement: "manual", VoterTarget: 3,
		RestrictedMs: 7 * 24 * 3600_000, PendingExpiryMs: 30 * 24 * 3600_000, AuditRetentionMs: 365 * 24 * 3600_000,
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

func (f *fake) EndpointsOfHosts(_ context.Context, id string, hosts []string, nebulaPort, apiPort int) ([]string, []string, error) {
	if nebulaPort == 0 {
		nebulaPort = 4242
	}
	if apiPort == 0 {
		apiPort = 8443
	}
	var eps, api []string
	for _, h := range hosts {
		eps, api = append(eps, fmt.Sprintf("%s:%d", h, nebulaPort)), append(api, fmt.Sprintf("https://%s:%d", h, apiPort))
	}
	return eps, api, nil
}

func (f *fake) SetNodeEndpointsOp(_ context.Context, id string, eps, api []string, overlap time.Duration, root sign.Signer) (proto.Message, error) {
	return &raftv1.SetNodeEndpoints{NodeId: id, Endpoints: eps, ApiEndpoints: api, OverlapMs: overlap.Milliseconds()}, nil
}

func (f *fake) RemoveNodeOp(_ context.Context, name string, root sign.Signer) (proto.Message, error) {
	return &raftv1.RemoveNode{NodeId: "nod_" + name}, nil
}

func (f *fake) SetConfigAgreementOp(_ context.Context, on bool, root sign.Signer) (proto.Message, error) {
	return &raftv1.SetConfigAgreement{Enabled: on}, nil
}

func (f *fake) SetEntitlementsOp(_ context.Context, on bool, root sign.Signer) (proto.Message, error) {
	return &raftv1.SetEntitlements{Required: on}, nil
}

func (f *fake) ManifestSwitches(context.Context) (bool, bool, error) {
	return !f.agreementOff, true, nil
}

func (f *fake) SetNodeCredentialsOp(_ context.Context, name string, on bool, _ sign.Signer) (proto.Message, error) {
	return &raftv1.SetNodeCredentials{NodeId: name, Credentials: on}, nil
}

func (f *fake) CredentialRolesOp(context.Context, sign.Signer) (proto.Message, []string, error) {
	return &raftv1.SetCredentialNodes{NodeIds: []string{"nod_1"}}, []string{"n1"}, nil
}

func (f *fake) Features(context.Context) (*apiv1.ListFeaturesResponse, error) {
	return &apiv1.ListFeaturesResponse{QuotaPercent: 90, GraceMs: 864000000, ActiveDevices: 4,
		NodeFeatures:  []*apiv1.NodeFeature{{Name: "op/60", LackingNodes: []string{"n2 (0.15.0)"}}, {Name: "cmd/39/1", Enabled: true}},
		NodeVersions:  []*apiv1.VersionCount{{Version: "0.19.0", Count: 2}, {Version: "0.15.0", Count: 1}},
		AgentVersions: []*apiv1.VersionCount{{Version: "0.19.0", Count: 3}, {Count: 1}},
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
		"make n2 a voter", "Waits for server nodes: " + featureLabel("op/60") + " (op/60; lacking: n2 (0.15.0))",
		"Server nodes: 0.19.0 ×2, 0.15.0 ×1", "Agents: 0.19.0 ×3, unknown ×1", "Enabled after the base of release 0.15.0: 1", "cmd/39/1", "device/test", "3 of 4", "Lacking: phone",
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
	check(url.Values{"on": {"on"}}, "/advanced/cluster/entitlements", func(o *raftv1.Operation) bool {
		return o.GetSetEntitlements().GetRequired()
	})
	check(url.Values{"on": {"off"}}, "/advanced/cluster/presence", func(o *raftv1.Operation) bool { // release 0.19
		return o.GetSetPresence() != nil && !o.GetSetPresence().GetOn()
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

func (f *fake) IssueUnmanaged(_ context.Context, device string) (*apiv1.IssueUnmanagedCertificateResponse, error) {
	f.record("issue " + device)
	return &apiv1.IssueUnmanagedCertificateResponse{Name: device, Ip4: "10.87.0.50", Network: "home",
		Certificate: []byte("CERT PEM\n"), CaBundle: []byte("CA PEM\n"), NotAfterMs: f.now().Add(720 * time.Hour).UnixMilli(),
		Lighthouses: []*apiv1.UnmanagedLighthouse{{Ip4: "10.87.0.1", Endpoints: []string{"192.0.2.1:4242"}}}}, nil
}

// TestAdvancedUnmanaged (release 0.16, step 2): the gate; add an unmanaged device with its public key (PEM) and
// authorize its certificate, then the files; renew; issue after an approval.
func TestAdvancedUnmanaged(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.unmanaged = true
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, want := range []string{"Unmanaged devices", "router", `name="max" value="off"`, "/advanced/unmanaged/dev_router/renew"} {
		if !strings.Contains(body, want) {
			t.Errorf("the advanced page has no %q", want)
		}
	}
	if strings.Contains(body, "Add an unmanaged device") {
		t.Error("the form to add while the gate is off")
	}
	e.apply(e.req("POST", "/advanced/unmanaged/gate", url.Values{"max": {"90d"}}, nil))
	if op := e.f.lastOp().GetSetUnmanagedClients(); op.GetMaxLifetimeMs() != 90*24*3600_000 {
		t.Fatalf("gate: %v", e.f.lastOp())
	}
	pub := make([]byte, 32)
	pem := string(cert.MarshalPublicKeyToPEM(cert.Curve_CURVE25519, pub))
	w := e.req("POST", "/advanced/unmanaged", url.Values{"name": {"phone2"}, "kind": {"user"}, "owner": {"bob"},
		"lifetime": {"30d"}, "pubkey": {pem}}, nil)
	loc := w.Header().Get("Location")
	e.apply(w)
	n := len(e.f.ops)
	add, auth := e.f.ops[n-2].GetAddUnmanagedDevice(), e.f.ops[n-1].GetAuthorizeUnmanagedCertificate()
	if add.GetName() != "phone2" || add.GetOwnerUserId() != "usr_bob" || len(add.GetNebulaPubkey()) != 32 ||
		auth.GetDeviceId() != add.GetDeviceId() || auth.GetLifetimeMs() != 30*24*3600_000 {
		t.Fatalf("add: %v", e.f.ops[n-2:])
	}
	done := e.req("GET", loc, nil, nil).Body.String()
	for _, want := range []string{"Download host.crt", "Download nebula.yml", "valid until", "10.87.0.1 → 192.0.2.1:4242"} {
		if !strings.Contains(done, want) {
			t.Errorf("the result has no %q", want)
		}
	}
	if f := e.req("GET", loc+"/file/nebula.yml", nil, nil); f.Code != 200 || !strings.Contains(f.Body.String(), "/etc/nebula/host.key") {
		t.Errorf("nebula.yml: %d %s", f.Code, f.Body)
	}
	for _, bad := range []url.Values{
		{"name": {"x"}, "kind": {"user"}, "owner": {"bob"}, "pubkey": {"not a key"}},
		{"name": {"x"}, "kind": {"user"}, "owner": {"carol"}, "pubkey": {pem}},
	} {
		if w := e.req("POST", "/advanced/unmanaged", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad device: %s", w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/advanced/unmanaged/dev_router/renew", url.Values{"lifetime": {"10d"}}, nil))
	if op := e.f.lastOp().GetAuthorizeUnmanagedCertificate(); op.GetDeviceId() != "dev_router" || op.GetLifetimeMs() != 10*24*3600_000 {
		t.Fatalf("renew: %v", e.f.lastOp())
	}
	w = e.req("POST", "/advanced/unmanaged/dev_router/issue", url.Values{}, nil)
	if !strings.HasPrefix(w.Header().Get("Location"), "/review/") || !e.f.called("issue router") {
		t.Fatalf("issue: %s", w.Header().Get("Location"))
	}
}

// TestRestrictedDevices (release 0.17): the lifecycle settings on Advanced; a restricted device in the list with
// Promote (ApproveDevice).
func TestRestrictedDevices(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, want := range []string{"New devices", `name="restricted" value="7d"`, `name="expiry" value="30d"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the advanced page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/advanced/lifecycle", url.Values{"restricted": {"3d"}, "expiry": {"14d"}, "forusers": {"on"}}, nil))
	if op := e.f.lastOp().GetSetDeviceLifecycle(); op.GetRestrictedMs() != 3*86400_000 || op.GetPendingExpiryMs() != 14*86400_000 ||
		!op.GetRestrictedForUsers() {
		t.Fatalf("lifecycle: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/advanced/lifecycle", url.Values{"restricted": {"1m"}, "expiry": {"14d"}}, nil); strings.HasPrefix(
		w.Header().Get("Location"), "/review/") {
		t.Error("a period of one minute")
	}
	e.f.restricted = true
	body = e.req("GET", "/devices", nil, nil).Body.String()
	if !strings.Contains(body, "restricted until") || !strings.Contains(body, "Promote (end the restriction)") {
		t.Errorf("the devices page:\n%s", body)
	}
	e.apply(e.req("POST", "/devices/dev_laptop/approve", url.Values{}, nil))
	if op := e.f.lastOp().GetApproveDevice(); op.GetDeviceId() != "dev_laptop" {
		t.Fatalf("promote: %v", e.f.lastOp())
	}
}

// TestInvitationsPage (plan 40 step c, S-61): the invitation link of the edge and the join descriptor of each IdP (on
// a button), each with a QR code and a text to copy.
func TestInvitationsPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.idps = []*apiv1.Idp{{Name: "corp"}}
	body := e.req("GET", "/invitations", nil, nil).Body.String()
	for _, want := range []string{"Invitations", "https://join.example.org/n/home/j", "Log in with corp", `<svg class="qr"`, "Not a secret",
		"Make the invitation"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	// S-61: a view makes no signed descriptor (and no audit record); the button makes it.
	if e.f.descriptors != 0 {
		t.Errorf("a view made %d descriptors", e.f.descriptors)
	}
	body = e.req("POST", "/invitations", url.Values{"idp": {"corp"}}, nil).Body.String()
	if e.f.descriptors != 1 || !strings.Contains(body, "MGJ1:corp") {
		t.Errorf("the button: %d descriptors\n%s", e.f.descriptors, body)
	}
}

// TestDescriptorValidity (plan 55 §6): the validity of the join descriptor of an IdP (invite -valid, idp descriptor
// -valid) on the page Invitations and on the page Advanced; by default 365 days.
func TestDescriptorValidity(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.idps = []*apiv1.Idp{{Id: "idp_1", Name: "corp"}}
	if body := e.req("GET", "/invitations", nil, nil).Body.String(); !strings.Contains(body, `name="valid" value="365d"`) {
		t.Fatalf("the page Invitations has no validity:\n%s", body)
	}
	e.req("POST", "/invitations", url.Values{"idp": {"corp"}}, nil)
	if e.f.descValid != 365*24*time.Hour {
		t.Errorf("default: %v", e.f.descValid)
	}
	e.req("POST", "/invitations", url.Values{"idp": {"corp"}, "valid": {"30d"}}, nil)
	if e.f.descValid != 30*24*time.Hour {
		t.Errorf("30d: %v", e.f.descValid)
	}
	n := e.f.descriptors
	if body := e.req("POST", "/invitations", url.Values{"idp": {"corp"}, "valid": {"soon"}}, nil).Body.String(); e.f.descriptors != n ||
		!strings.Contains(body, "a duration such as") {
		t.Errorf("a wrong validity made a descriptor:\n%s", body)
	}
	if body := e.req("GET", "/advanced", nil, nil).Body.String(); !strings.Contains(body, `/advanced/idps/idp_1/descriptor`) ||
		!strings.Contains(body, `name="valid" value="365d"`) {
		t.Fatalf("the page Advanced has no validity of the descriptor")
	}
	e.req("POST", "/advanced/idps/idp_1/descriptor", url.Values{"valid": {"90d"}}, nil)
	if e.f.descValid != 90*24*time.Hour {
		t.Errorf("advanced 90d: %v", e.f.descValid)
	}
}

// TestApprovalsFormValues (S-170, SR-2026-12-06): the form of each risk class has the values of the active table, so
// that a change of one part (or of the waiting time) does not lower the other parts.
func TestApprovalsFormValues(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	i := strings.Index(body, `name="class" value="high"`)
	if i < 0 {
		t.Fatalf("no form of the class high: %s", body)
	}
	form := body[i:]
	form = form[:strings.Index(form, "</form>")]
	for _, want := range []string{"<option selected>each-change</option>", "<option selected>2</option>",
		"<option selected>owner</option>", `value="72h"`} {
		if !strings.Contains(form, want) {
			t.Errorf("the form of the class high has no %q: %s", want, form)
		}
	}
}

// TestNodeEndpoints (plan 55 §6): new public endpoints of a server node without an offline root (node endpoints);
// with an offline root, the CLI command.
func TestNodeEndpoints(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if body := e.req("GET", "/advanced", nil, nil).Body.String(); !strings.Contains(body, "/advanced/nodes/nod_n1/endpoints") {
		t.Fatal("no form for the endpoints")
	}
	if loc := e.req("POST", "/advanced/nodes/nod_n1/endpoints", url.Values{"hosts": {"https://x/"}}, nil).Header().Get("Location"); !strings.Contains(loc, "error") {
		t.Fatalf("a URL as a host: %s", loc)
	}
	e.apply(e.req("POST", "/advanced/nodes/nod_n1/endpoints", url.Values{"hosts": {"n1.example.org, 192.0.2.7"},
		"api_port": {"9443"}, "overlap": {"3d"}}, nil))
	op := e.f.lastOp().GetSetNodeEndpoints()
	if op.GetNodeId() != "nod_n1" || strings.Join(op.GetEndpoints(), " ") != "n1.example.org:4242 192.0.2.7:4242" ||
		op.GetApiEndpoints()[0] != "https://n1.example.org:9443" || op.GetOverlapMs() != 3*86400_000 {
		t.Fatalf("endpoints: %v", e.f.lastOp())
	}
	e.f.offlineRoot = true
	if loc := e.req("POST", "/advanced/nodes/nod_n1/endpoints", url.Values{"hosts": {"n1.example.org"}}, nil).Header().Get("Location"); !strings.Contains(loc, "root-key") {
		t.Fatalf("offline root: %s", loc)
	}
}
