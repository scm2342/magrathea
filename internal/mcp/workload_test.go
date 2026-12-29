package mcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

func (f *fake) WorkloadClasses(context.Context) (*apiv1.ListWorkloadClassesResponse, error) {
	return &apiv1.ListWorkloadClassesResponse{Classes: []*apiv1.WorkloadClassInfo{{
		Class:   &raftv1.PutWorkloadClass{Id: "wlc_1", Name: "app", ProfileId: "prf_app", MaxInstances: 10, Identity: true},
		Profile: "app", State: "active", Instances: 3,
		Tokens: []*apiv1.WorkloadTokenInfo{{Id: "wlt_1", MaxUses: 5, Uses: 2, Instance: "web1",
			ExpiresMs: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli(), CreatedBy: "usr_1"}},
	}}}, f.auth()
}

func (f *fake) PutWorkloadClassOp(_ context.Context, s admin.WorkloadClassSpec) (*raftv1.PutWorkloadClass, error) {
	if s.Name != "app" && s.Profile == "" {
		return nil, fmt.Errorf("a new workload class needs the profile")
	}
	return &raftv1.PutWorkloadClass{Id: "wlc_" + s.Name, Name: s.Name, MaxInstances: s.MaxInstances,
		TokenLifetimeMs: s.TokenLifetime.Milliseconds(), Identity: s.Identity == "on"}, f.auth()
}

func (f *fake) WorkloadClassRemoveOp(_ context.Context, name string) (*raftv1.Operation, error) {
	return admin.Op(&raftv1.RemoveWorkloadClass{ClassId: "wlc_1"}), f.auth()
}

func (f *fake) WorkloadStateOp(_ context.Context, name, state string) (*raftv1.Operation, error) {
	return admin.Op(&raftv1.SetWorkloadClassState{ClassId: "wlc_1", State: state}), f.auth()
}

func (f *fake) NewWorkloadToken(_ context.Context, class, instance string, uses uint32, valid time.Duration) (*raftv1.CreateWorkloadToken, string, error) {
	if f.tokenFile { // as admin.NewWorkloadToken: the value in the token directory
		id, err := ids.New(ids.WorkloadToken, time.Now())
		if err != nil {
			return nil, "", err
		}
		dir, _ := admin.TokenDir()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, "", err
		}
		if err := os.WriteFile(filepath.Join(dir, id), []byte(`{"value":"mgw_value"}`), 0o600); err != nil {
			return nil, "", err
		}
		return &raftv1.CreateWorkloadToken{Id: id, ClassId: "wlc_1", MaxUses: uses}, "mgw_value", f.auth()
	}
	return &raftv1.CreateWorkloadToken{Id: "wlt_2", ClassId: "wlc_1", Instance: instance, MaxUses: uses,
		ExpiresMs: valid.Milliseconds()}, "mgw_value", f.auth()
}

func (f *fake) WorkloadTokenRevokeOp(_ context.Context, class, token string) (*raftv1.Operation, error) {
	return admin.Op(&raftv1.RevokeWorkloadToken{TokenId: token}), f.auth()
}

func (f *fake) WorkloadClassJoin(_ context.Context, class string, valid time.Duration) (string, error) {
	if class != "api" {
		return "", fmt.Errorf("the workload class %s has no Kubernetes ServiceAccount", class)
	}
	return fmt.Sprintf("MGJ1:%s:%v", class, valid), f.auth()
}

// TestWorkloadClassJoinTool (plan 73 §14): the join text of a class with a ServiceAccount is a read (no token).
func TestWorkloadClassJoinTool(t *testing.T) {
	cs := session{connect2(t, &fake{}, Options{})}
	out, isErr := cs.call(t, "get_workload_class_join_text", map[string]any{"class": "api", "valid_days": 30})
	if isErr || !strings.Contains(out, "MGJ1:api:720h0m0s") {
		t.Errorf("get_workload_class_join_text: %s", out)
	}
	if out, isErr = cs.call(t, "get_workload_class_join_text", map[string]any{"class": "api"}); isErr ||
		!strings.Contains(out, "MGJ1:api:8760h0m0s") {
		t.Errorf("the default validity: %s", out)
	}
	if out, isErr = cs.call(t, "get_workload_class_join_text", map[string]any{"class": "app"}); !isErr {
		t.Errorf("a class without a ServiceAccount: %s", out)
	}
}

// TestWorkloadTools (plan 73 §12): the read of the classes, and the proposals never carry the value of a token.
func TestWorkloadTools(t *testing.T) {
	cs := session{connect2(t, &fake{}, Options{})}
	out, isErr := cs.call(t, "list_workload_classes", nil)
	if isErr {
		t.Fatal(out)
	}
	for _, want := range []string{`"name":"app"`, `"instances":3`, `"token_lifetime":"24h0m0s"`, `"identity":true`,
		`"id":"wlt_1"`, `"instance":"web1"`} {
		if !strings.Contains(out, want) {
			t.Errorf("list_workload_classes: no %s in %s", want, out)
		}
	}
	tok, isErr := cs.call(t, "propose_workload_token_create", map[string]any{"class": "app", "uses": 3, "valid": "2h"})
	if isErr || strings.Contains(tok, "mgw_value") {
		t.Errorf("the value of the token is in the answer: %s", tok)
	}
}

// TestWorkloadTokenForgotten (S-642, SR-2026-12-29): when the proposal of a class token fails, the value does not stay
// in the token directory.
func TestWorkloadTokenForgotten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tokens")
	t.Setenv("MAGRATHEA_TOKEN_DIR", dir)
	cs := session{connect2(t, &fake{tokenFile: true, proposeErr: errors.New("the server refused it")}, Options{})}
	if _, isErr := cs.call(t, "propose_workload_token_create", map[string]any{"class": "app"}); !isErr {
		t.Fatal("the proposal passed")
	}
	if e, _ := os.ReadDir(dir); len(e) != 0 {
		t.Errorf("the value of a token that is not proposed: %v", e)
	}
}
