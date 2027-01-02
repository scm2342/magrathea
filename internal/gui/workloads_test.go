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
	"github.com/scm2342/magrathea/internal/admin"
)

// The workload classes of the fake (release 0.58, plan 73 §12): the class app with one open token.
func (f *fake) WorkloadClasses(context.Context) (*apiv1.ListWorkloadClassesResponse, error) {
	return &apiv1.ListWorkloadClassesResponse{Classes: []*apiv1.WorkloadClassInfo{{
		Class: &raftv1.PutWorkloadClass{Id: "wlc_01M8T0K3R4Q5W6E7R8T9Y0U1I2", Name: "app", ProfileId: "prf_app", MaxInstances: 10,
			Identity: true},
		Profile: "app", State: "active", Instances: 3, IdentityState: "active", IdentityMode: "certificate",
		Tokens: []*apiv1.WorkloadTokenInfo{{Id: "wlt_1", MaxUses: 5, Uses: 2, Instance: "web1",
			ExpiresMs: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli()}},
	}, {
		Class: &raftv1.PutWorkloadClass{Id: "wlc_2", Name: "api", ProfileId: "prf_app", MaxInstances: 4,
			K8SClusterId: "k8c_1", K8SNamespace: "shop", K8SServiceAccount: "api"},
		Profile: "app", State: "active", K8SCluster: "prod",
	}}}, nil
}

// WorkloadClassJoin of the fake: only the class api has a cluster.
func (f *fake) WorkloadClassJoin(_ context.Context, class string, valid time.Duration) (string, error) {
	if class != "api" {
		return "", fmt.Errorf("the workload class %s has no Kubernetes cluster", class)
	}
	f.descValid = valid
	return "MGJ1:" + class, nil
}

func (f *fake) PutWorkloadClassOp(_ context.Context, s admin.WorkloadClassSpec) (*raftv1.PutWorkloadClass, error) {
	if s.Name != "app" && s.Profile == "" {
		return nil, fmt.Errorf("a new workload class needs the profile")
	}
	return &raftv1.PutWorkloadClass{Id: "wlc_" + s.Name, Name: s.Name, MaxInstances: s.MaxInstances,
		TokenLifetimeMs: s.TokenLifetime.Milliseconds(), Identity: s.Identity == "on", K8SNamespace: s.K8sNamespace}, nil
}

func (f *fake) WorkloadClassRemoveOp(_ context.Context, name string) (*raftv1.Operation, error) {
	if name != "app" {
		return nil, fmt.Errorf("no workload class %s", name)
	}
	return admin.Op(&raftv1.RemoveWorkloadClass{ClassId: "wlc_1"}), nil
}

func (f *fake) WorkloadStateOp(_ context.Context, name, state string) (*raftv1.Operation, error) {
	return admin.Op(&raftv1.SetWorkloadClassState{ClassId: "wlc_1", State: state}), nil
}

func (f *fake) NewWorkloadToken(_ context.Context, class, instance string, uses uint32, valid time.Duration) (*raftv1.CreateWorkloadToken, string, error) {
	return &raftv1.CreateWorkloadToken{Id: "wlt_2", ClassId: "wlc_1", Instance: instance, MaxUses: uses,
		ExpiresMs: valid.Milliseconds()}, "mgw_value", nil
}

func (f *fake) WorkloadTokenRevokeOp(_ context.Context, class, token string) (*raftv1.Operation, error) {
	return admin.Op(&raftv1.RevokeWorkloadToken{TokenId: token}), nil
}

// TestWorkloadsPage (plan 73 §12): the classes with their tokens; add, change, suspend and remove a class; make and
// revoke a token.
func TestWorkloadsPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := strings.ReplaceAll(e.req("GET", "/workloads", nil, nil).Body.String(), "<wbr>", "")
	for _, want := range []string{"profile app, 3 of 10 instances, 1 open tokens (at most 24h0m0s), active, identity of the caller",
		"wlt_1", "2 of 5 uses", "instance web1", "Add a workload class", `<datalist id="profiles">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Workloads has no %q", want)
		}
	}
	open := e.req("GET", "/workloads?open=app", nil, nil).Body.String()
	for _, want := range []string{"/workloads/app/token", "/workloads/app/suspend", "/workloads/app/remove"} {
		if !strings.Contains(open, want) {
			t.Errorf("the open class has no %q", want)
		}
	}
	e.apply(e.req("POST", "/workloads", url.Values{"name": {"web"}, "profile": {"web"}, "max": {"5"},
		"lifetime": {"7d"}, "identity": {"on"}}, nil))
	op := e.f.lastOp().GetPutWorkloadClass()
	if op.GetName() != "web" || op.GetMaxInstances() != 5 || op.GetTokenLifetimeMs() != (7*24*time.Hour).Milliseconds() ||
		!op.GetIdentity() {
		t.Fatalf("add a class: %v", e.f.lastOp())
	}
	for _, bad := range []url.Values{{"name": {"web"}}, {"name": {""}}, {"name": {"app"}, "max": {"many"}},
		{"name": {"app"}, "lifetime": {"soon"}}} {
		if w := e.req("POST", "/workloads", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad class %v: %s", bad, w.Header().Get("Location"))
		}
	}
	e.apply(e.req("POST", "/workloads/app/suspend", url.Values{}, nil))
	if op := e.f.lastOp().GetSetWorkloadClassState(); op.GetState() != "suspended" {
		t.Fatalf("suspend: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/workloads/app/revoke", url.Values{"token": {"wlt_1"}}, nil))
	if op := e.f.lastOp().GetRevokeWorkloadToken(); op.GetTokenId() != "wlt_1" {
		t.Fatalf("revoke: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/workloads/app/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetRemoveWorkloadClass(); op.GetClassId() != "wlc_1" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/workloads/app/token", url.Values{"uses": {"0"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "nothing+changed") {
		t.Errorf("a token with 0 uses: %s", w.Header().Get("Location"))
	}
	if w := e.req("POST", "/workloads/app/delete", url.Values{}, nil); w.Code != 404 {
		t.Errorf("an unknown action: %d", w.Code)
	}
}

// TestWorkloadClassJoin (plan 73 §14): a class with a ServiceAccount gives its join text as a download; a class
// without a cluster has no button and no join text.
func TestWorkloadClassJoin(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if open := e.req("GET", "/workloads?open=api", nil, nil).Body.String(); !strings.Contains(open, "/workloads/api/join") {
		t.Error("the class api has no button for the join text")
	}
	if open := e.req("GET", "/workloads?open=app", nil, nil).Body.String(); strings.Contains(open, "/workloads/app/join") {
		t.Error("the class app without a cluster has a button for the join text")
	}
	w := e.req("POST", "/workloads/api/join", url.Values{"valid": {"30d"}}, nil)
	if w.Body.String() != "MGJ1:api\n" || !strings.Contains(w.Header().Get("Content-Disposition"), "magrathea-api.mgjoin") {
		t.Errorf("the join text: %d %q %q", w.Code, w.Body.String(), w.Header().Get("Content-Disposition"))
	}
	if e.f.descValid != 30*24*time.Hour {
		t.Errorf("the validity: %v", e.f.descValid)
	}
	if w := e.req("POST", "/workloads/app/join", url.Values{}, nil); !strings.Contains(w.Header().Get("Location"),
		"no+Kubernetes+cluster") {
		t.Errorf("a class without a cluster: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// TestWorkloadTokenResult (S-631): the result of a class token names the class, the uses, the end and that the text is
// a secret, without the lines for a device (QR code, magrathea up, "one device, 24 hours"); also after the approval of
// a proposal on the page Changes.
func TestWorkloadTokenResult(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	check := func(what, body string) {
		t.Helper()
		for _, want := range []string{"workload class app", "3 uses", "secret", "MGJ1:"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: no %q", what, want)
			}
		}
		for _, not := range []string{"Scan the code", "magrathea up", "one device", "new device"} {
			if strings.Contains(body, not) {
				t.Errorf("%s: %q", what, not)
			}
		}
	}
	loc := e.req("POST", "/workloads/app/token", url.Values{"uses": {"3"}}, nil).Header().Get("Location")
	e.req("POST", loc, url.Values{"action": {"apply"}}, nil)
	check("the token", e.req("GET", loc, nil, nil).Body.String())

	e.f.extraOp = admin.Op(&raftv1.CreateWorkloadToken{Id: "wlt_mcp", ClassId: "wlc_01M8T0K3R4Q5W6E7R8T9Y0U1I2", MaxUses: 3,
		ExpiresMs: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli()})
	loc = e.req("POST", "/changes/chg_1/approve", url.Values{}, nil).Header().Get("Location")
	e.req("POST", loc, url.Values{"action": {"apply"}}, nil)
	body := e.req("GET", loc, nil, nil).Body.String()
	check("the approval", body)
	if !strings.Contains(body, "2027-01-02") {
		t.Error("the approval: no end of the token")
	}
}

// TestWorkloadReviewNames (S-632): the review of a change set names the workload class of an operation, not only its
// ID.
func TestWorkloadReviewNames(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.f.extraOp = admin.Op(&raftv1.RemoveWorkloadClass{ClassId: "wlc_01M8T0K3R4Q5W6E7R8T9Y0U1I2"})
	loc := e.req("POST", "/changes/chg_1/approve", url.Values{}, nil).Header().Get("Location")
	if body := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(body, "app (wlc_01M8T0K3R4Q5W6E7R8T9Y0U1I2)") {
		t.Errorf("the review does not name the class:\n%s", body)
	}
}
