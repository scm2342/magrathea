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
		Class: &raftv1.PutWorkloadClass{Id: "wlc_1", Name: "app", ProfileId: "prf_app", MaxInstances: 10,
			Identity: true},
		Profile: "app", State: "active", Instances: 3,
		Tokens: []*apiv1.WorkloadTokenInfo{{Id: "wlt_1", MaxUses: 5, Uses: 2, Instance: "web1",
			ExpiresMs: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli()}},
	}}}, nil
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
