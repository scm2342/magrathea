package mcp

// The tools of the workload classes of dark services (release 0.58, plan 73 §12): the read list_workload_classes
// (admin workload class list|show) and the proposals of admin workload class put|remove|suspend|resume and admin
// workload token create|revoke. MCP never sees the value of a token: it stays in the token directory of this device
// (as a join token), and the person reads the join text after the approval (magrathea admin token show <token ID>).

import (
	"context"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// backendWorkload are the functions of the Backend for the workload classes (admin.Client has them).
type backendWorkload interface {
	WorkloadClasses(ctx context.Context) (*apiv1.ListWorkloadClassesResponse, error)
	PutWorkloadClassOp(ctx context.Context, s admin.WorkloadClassSpec) (*raftv1.PutWorkloadClass, error)
	WorkloadClassRemoveOp(ctx context.Context, name string) (*raftv1.Operation, error)
	WorkloadStateOp(ctx context.Context, name, state string) (*raftv1.Operation, error)
	NewWorkloadToken(ctx context.Context, class, instance string, uses uint32, valid time.Duration) (*raftv1.CreateWorkloadToken, string, error)
	WorkloadTokenRevokeOp(ctx context.Context, class, token string) (*raftv1.Operation, error)
	WorkloadClassJoin(ctx context.Context, class string, valid time.Duration) (string, error)
}

// addWorkload adds the tools of the workload classes.
func addWorkload(s *mcp.Server, t *tools) {
	addRead(s, "list_workload_classes", "The workload classes of dark services (applications with the library"+
		" libmagrathea-embed): the profile of the instances, the maximum and the current number of instances, the"+
		" token lifetime, the option identity, the state (active or suspended), the binding to a Kubernetes"+
		" ServiceAccount, and the open tokens (never their values)."+untrusted, t.listWorkloadClasses)
	addRead(s, "get_workload_class_join_text", "The join text of a workload class with a Kubernetes ServiceAccount (as"+
		" `magrathea admin workload class join`): no token and no secret; the instances enroll with their"+
		" ServiceAccount token. A class without a ServiceAccount has no join text: its instances join with a token"+
		" of the class (propose_workload_token_create). The server records the join text in the audit log.",
		t.getWorkloadClassJoin)
	addPropose(s, t, "propose_workload_class_put", "Propose a new workload class, or changes of one (as `magrathea"+
		" admin workload class put`). A new class needs the profile (strict outbound, no other devices, no join token)."+
		" An empty value keeps the value of an existing class. The class makes devices without a person: a critical"+
		" change."+proposeNote, false, t.proposeWorkloadClassPut)
	addPropose(s, t, "propose_workload_class_remove", "Propose the removal of a workload class: it revokes all its"+
		" instances and its tokens (critical)."+proposeNote, true, t.proposeWorkloadClassRemove)
	addPropose(s, t, "propose_workload_class_suspend", "Propose to suspend a workload class: no new instance and no"+
		" renewal (low)."+proposeNote, true, t.proposeWorkloadClassState("suspended"))
	addPropose(s, t, "propose_workload_class_resume", "Propose to resume a suspended workload class (high)."+
		proposeNote, false, t.proposeWorkloadClassState("active"))
	addPropose(s, t, "propose_workload_token_create", "Propose a token of a workload class (one use: medium; more"+
		" uses: high, a long-lived secret). The value stays on this device; after the approval the person reads the"+
		" join text with `magrathea admin token show <token ID>` and gives it to the application."+proposeNote, false,
		t.proposeWorkloadTokenCreate)
	addPropose(s, t, "propose_workload_token_revoke", "Propose the revocation of an open token of a workload class"+
		" (low)."+proposeNote, true, t.proposeWorkloadTokenRevoke)
}

// WorkloadClassList is the result of list_workload_classes.
type WorkloadClassList struct {
	Classes []WorkloadClass `json:"classes"`
}

// WorkloadClass is a class of list_workload_classes.
type WorkloadClass struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Profile       string `json:"profile"`
	State         string `json:"state"`
	MaxInstances  uint32 `json:"max_instances"`
	Instances     uint32 `json:"instances"`
	TokenLifetime string `json:"token_lifetime"`
	Identity      bool   `json:"identity"`
	IdentityState string `json:"identity_state,omitempty"` // plan 74 step f: off, on (active), on (waits: …)
	// Plan 77 §4.3, §4.6: identity: strict (MCP reads it and does not set it), the mode (certificate, table or
	// strict), the reason of the mode table (gate, warm-up or capability) and the end of the warm-up.
	IdentityStrict       bool            `json:"identity_strict,omitempty"`
	IdentityMode         string          `json:"identity_mode,omitempty"`
	IdentityModeReason   string          `json:"identity_mode_reason,omitempty"`
	IdentityCertFrom     string          `json:"identity_cert_from,omitempty"`
	K8sCluster           string          `json:"k8s_cluster,omitempty"`
	K8sNamespace         string          `json:"k8s_namespace,omitempty"`
	K8sServiceAccount    string          `json:"k8s_service_account,omitempty"`
	K8sServiceAccountUID string          `json:"k8s_service_account_uid,omitempty"`
	Tokens               []WorkloadToken `json:"tokens"`
}

// WorkloadToken is an open token of a class.
type WorkloadToken struct {
	ID        string `json:"id"`
	Instance  string `json:"instance,omitempty"`
	MaxUses   uint32 `json:"max_uses"`
	Uses      uint32 `json:"uses"`
	Expires   string `json:"expires"`
	CreatedBy string `json:"created_by"`
	Created   string `json:"created"`
}

func (t *tools) listWorkloadClasses(ctx context.Context, _ struct{}) (WorkloadClassList, error) {
	l, err := t.b.WorkloadClasses(ctx)
	if err != nil {
		return WorkloadClassList{}, err
	}
	out := WorkloadClassList{Classes: []WorkloadClass{}}
	for _, w := range l.GetClasses() {
		c := w.GetClass()
		life := admin.DefaultWorkloadTokenLifetime
		if ms := c.GetTokenLifetimeMs(); ms > 0 {
			life = time.Duration(ms) * time.Millisecond
		}
		wc := WorkloadClass{ID: c.GetId(), Name: textsafe.Clean(c.GetName()), Profile: textsafe.Clean(w.GetProfile()), State: w.GetState(),
			MaxInstances: c.GetMaxInstances(), Instances: w.GetInstances(), TokenLifetime: life.String(),
			Identity: c.GetIdentity(), IdentityState: admin.IdentityText(admin.IdentityKindWorkload,
				admin.IdentityStatus{State: w.GetIdentityState(), Waits: w.GetIdentityWaits()}), K8sCluster: textsafe.Clean(w.GetK8SCluster()), K8sNamespace: c.GetK8SNamespace(),
			K8sServiceAccount: c.GetK8SServiceAccount(), K8sServiceAccountUID: c.GetK8SServiceAccountUid(),
			IdentityStrict: c.GetIdentityStrict(), IdentityMode: w.GetIdentityMode(),
			IdentityModeReason: w.GetIdentityModeReason(), IdentityCertFrom: ms(w.GetIdentityCertFromMs()),
			Tokens: []WorkloadToken{}}
		for _, x := range w.GetTokens() {
			wc.Tokens = append(wc.Tokens, WorkloadToken{ID: x.GetId(), Instance: textsafe.Clean(x.GetInstance()),
				MaxUses: x.GetMaxUses(), Uses: x.GetUses(),
				Expires:   time.UnixMilli(x.GetExpiresMs()).UTC().Format(time.RFC3339),
				CreatedBy: x.GetCreatedBy(), Created: time.UnixMilli(x.GetCreatedMs()).UTC().Format(time.RFC3339)})
		}
		out.Classes = append(out.Classes, wc)
	}
	return out, nil
}

// WorkloadClassInput is the input of propose_workload_class_put.
type WorkloadClassInput struct {
	Name                 string `json:"name" jsonschema:"the name of the class: a DNS label; it does not change"`
	Profile              string `json:"profile,omitempty" jsonschema:"the profile of the instances; it does not change"`
	MaxInstances         uint32 `json:"max_instances,omitempty" jsonschema:"the maximum number of instances (1 to 1000; default 10)"`
	TokenLifetime        string `json:"token_lifetime,omitempty" jsonschema:"the longest lifetime of a token of the class, for example 24h (at most 30d)"`
	Identity             string `json:"identity,omitempty" jsonschema:"on: the application gets the identity of the caller; off" enum:"on,off"`
	K8sCluster           string `json:"k8s_cluster,omitempty" jsonschema:"the Kubernetes cluster of a ServiceAccount whose tokens enroll instances"`
	K8sNamespace         string `json:"k8s_namespace,omitempty" jsonschema:"the namespace of that ServiceAccount"`
	K8sServiceAccount    string `json:"k8s_service_account,omitempty" jsonschema:"the name of that ServiceAccount"`
	K8sServiceAccountUID string `json:"k8s_service_account_uid,omitempty" jsonschema:"the UID of that ServiceAccount"`
	NoK8s                bool   `json:"no_k8s,omitempty" jsonschema:"remove the binding to a ServiceAccount"`
}

func (t *tools) proposeWorkloadClassPut(ctx context.Context, in WorkloadClassInput) ([]*raftv1.Operation, error) {
	spec := admin.WorkloadClassSpec{Name: in.Name, Profile: in.Profile, MaxInstances: in.MaxInstances,
		Identity: in.Identity, K8sCluster: in.K8sCluster, K8sNamespace: in.K8sNamespace,
		K8sServiceAccount: in.K8sServiceAccount, K8sServiceAccountUID: in.K8sServiceAccountUID, NoK8s: in.NoK8s}
	if in.TokenLifetime != "" {
		d, err := admin.ParseDuration(in.TokenLifetime)
		if err != nil {
			return nil, err
		}
		spec.TokenLifetime = d
	}
	o, err := t.b.PutWorkloadClassOp(ctx, spec)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(o)}, nil
}

// WorkloadClassName is the input of propose_workload_class_remove.
type WorkloadClassName struct {
	Name string `json:"name" jsonschema:"the name of the class"`
}

func (t *tools) proposeWorkloadClassRemove(ctx context.Context, in WorkloadClassName) ([]*raftv1.Operation, error) {
	op, err := t.b.WorkloadClassRemoveOp(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{op}, nil
}

// proposeWorkloadClassState is propose_workload_class_suspend and propose_workload_class_resume.
func (t *tools) proposeWorkloadClassState(state string) func(context.Context, WorkloadClassName) ([]*raftv1.Operation, error) {
	return func(ctx context.Context, in WorkloadClassName) ([]*raftv1.Operation, error) {
		op, err := t.b.WorkloadStateOp(ctx, in.Name, state)
		if err != nil {
			return nil, err
		}
		return []*raftv1.Operation{op}, nil
	}
}

// WorkloadTokenInput is the input of propose_workload_token_create.
type WorkloadTokenInput struct {
	Class    string `json:"class" jsonschema:"the name of the class"`
	Uses     uint32 `json:"uses,omitempty" jsonschema:"the number of enrollments (1 to 1000; default 1)"`
	Instance string `json:"instance,omitempty" jsonschema:"a fixed name of the instance (a slot: each enrollment gives this device new keys; the name of an instance that exists makes the review high)"`
	Valid    string `json:"valid,omitempty" jsonschema:"the validity, for example 24h (default: the token lifetime of the class)"`
}

func (t *tools) proposeWorkloadTokenCreate(ctx context.Context, in WorkloadTokenInput) ([]*raftv1.Operation, error) {
	var valid time.Duration
	if in.Valid != "" {
		d, err := admin.ParseDuration(in.Valid)
		if err != nil {
			return nil, err
		}
		valid = d
	}
	o, _, err := t.b.NewWorkloadToken(ctx, in.Class, in.Instance, in.Uses, valid)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(o)}, nil
}

// WorkloadTokenRef is the input of propose_workload_token_revoke.
type WorkloadTokenRef struct {
	Class string `json:"class" jsonschema:"the name of the class"`
	Token string `json:"token" jsonschema:"the ID of the token (wlt_...)"`
}

func (t *tools) proposeWorkloadTokenRevoke(ctx context.Context, in WorkloadTokenRef) ([]*raftv1.Operation, error) {
	op, err := t.b.WorkloadTokenRevokeOp(ctx, in.Class, in.Token)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{op}, nil
}

// WorkloadClassJoinInput is the input of get_workload_class_join_text.
type WorkloadClassJoinInput struct {
	Class     string `json:"class" jsonschema:"the name of the workload class"`
	ValidDays int    `json:"valid_days,omitempty" jsonschema:"the validity in days (default 365, at most 1095)"`
}

// WorkloadClassJoin is the result of get_workload_class_join_text.
type WorkloadClassJoin struct {
	JoinText string `json:"join_text"`
	Note     string `json:"note"`
}

func (t *tools) getWorkloadClassJoin(ctx context.Context, in WorkloadClassJoinInput) (WorkloadClassJoin, error) {
	days := in.ValidDays
	if days <= 0 {
		days = 365
	}
	text, err := t.b.WorkloadClassJoin(ctx, in.Class, time.Duration(days)*24*time.Hour)
	if err != nil {
		return WorkloadClassJoin{}, err
	}
	return WorkloadClassJoin{JoinText: text, Note: "Give the join text to the application (the library" +
		" function magrathea_embed_config_set_join); each pod enrolls with its ServiceAccount token."}, nil
}
