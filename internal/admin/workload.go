package admin

// The workload classes of dark services (release 0.58, plan 73 §12): the operations of the frontends (the CLI, the
// web GUI, the TUI and MCP build them here).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"regexp"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// DefaultWorkloadInstances is the maximum number of instances of a new class without a value.
const DefaultWorkloadInstances = 10

// DefaultWorkloadTokenLifetime is the token lifetime of a class without a value (the state machine has the same
// default).
const DefaultWorkloadTokenLifetime = 24 * time.Hour

// MaxWorkloadTokenUses is the most uses of a token of a class (the server checks it too).
const MaxWorkloadTokenUses = 1000

// dnsLabel is the rule of the server for the name of an instance.
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// WorkloadClasses returns the classes with their open tokens.
func (c *Client) WorkloadClasses(ctx context.Context) (*apiv1.ListWorkloadClassesResponse, error) {
	var resp *connect.Response[apiv1.ListWorkloadClassesResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListWorkloadClasses(ctx, connect.NewRequest(&apiv1.ListWorkloadClassesRequest{}))
		return err
	}); err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// WorkloadClass finds a class by its name (nil: none).
func (c *Client) WorkloadClass(ctx context.Context, name string) (*apiv1.WorkloadClassInfo, error) {
	l, err := c.WorkloadClasses(ctx)
	if err != nil {
		return nil, err
	}
	for _, w := range l.GetClasses() {
		if w.GetClass().GetName() == name {
			return w, nil
		}
	}
	return nil, nil
}

// mustWorkloadClass finds a class by its name, or returns an error.
func (c *Client) mustWorkloadClass(ctx context.Context, name string) (*apiv1.WorkloadClassInfo, error) {
	w, err := c.WorkloadClass(ctx, name)
	if err == nil && w == nil {
		err = fmt.Errorf("no workload class %s", name)
	}
	return w, err
}

// WorkloadClassSpec are the values of a put. An empty value keeps the value of an existing class.
type WorkloadClassSpec struct {
	Name, Profile string
	MaxInstances  uint32
	TokenLifetime time.Duration
	Identity      string // on, off or empty
	// IdentityStrict is the option identity: strict (plan 77 §4.6): on, off or empty. The option identity off turns
	// it off.
	IdentityStrict string
	// The Kubernetes binding (all four, or none); NoK8s removes it.
	K8sCluster, K8sNamespace, K8sServiceAccount, K8sServiceAccountUID string
	NoK8s                                                             bool
}

// PutWorkloadClassOp returns the operation of a new or changed class. A change sends only the given fields; the state
// keeps the others (as S-345).
func (c *Client) PutWorkloadClassOp(ctx context.Context, s WorkloadClassSpec) (*raftv1.PutWorkloadClass, error) {
	if s.Name == "" {
		return nil, fmt.Errorf("a workload class needs a name")
	}
	if s.Identity != "" && s.Identity != "on" && s.Identity != "off" {
		return nil, fmt.Errorf("identity %q: on or off", s.Identity)
	}
	if s.IdentityStrict != "" && s.IdentityStrict != "on" && s.IdentityStrict != "off" {
		return nil, fmt.Errorf("identity-strict %q: on or off", s.IdentityStrict)
	}
	old, err := c.WorkloadClass(ctx, s.Name)
	if err != nil {
		return nil, err
	}
	o := &raftv1.PutWorkloadClass{Name: s.Name, MaxInstances: s.MaxInstances, Identity: s.Identity == "on",
		TokenLifetimeMs: s.TokenLifetime.Milliseconds()}
	if old != nil {
		o.Id, o.ProfileId = old.GetClass().GetId(), old.GetClass().GetProfileId()
		if s.Profile != "" && s.Profile != old.GetProfile() {
			return nil, fmt.Errorf("the profile of a class does not change (%s)", old.GetProfile())
		}
	} else {
		if s.Profile == "" {
			return nil, fmt.Errorf("a new workload class needs the profile")
		}
		if o.Id, err = c.NewID(ids.WorkloadClass); err != nil {
			return nil, err
		}
		p, err := c.Profile(ctx, s.Profile)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("no profile %s", s.Profile)
		}
		o.ProfileId = p.GetId()
		if o.MaxInstances == 0 {
			o.MaxInstances = DefaultWorkloadInstances
		}
	}
	k8s := s.K8sCluster != "" || s.K8sNamespace != "" || s.K8sServiceAccount != "" || s.K8sServiceAccountUID != ""
	if k8s && s.NoK8s {
		return nil, fmt.Errorf("the Kubernetes binding and no binding")
	}
	if k8s {
		l, err := c.K8sClusters(ctx)
		if err != nil {
			return nil, err
		}
		for _, k := range l.GetClusters() {
			if k.GetCluster().GetName() == s.K8sCluster {
				o.K8SClusterId = k.GetCluster().GetId()
			}
		}
		if o.K8SClusterId == "" {
			return nil, fmt.Errorf("no Kubernetes cluster %q", s.K8sCluster)
		}
		o.K8SNamespace, o.K8SServiceAccount, o.K8SServiceAccountUid = s.K8sNamespace, s.K8sServiceAccount,
			s.K8sServiceAccountUID
	}
	// Plan 77 §4.6: identity: strict keeps its value when it is not given; the option identity off turns it off. The
	// state machine refuses it without the option identity.
	identity := s.Identity == "on" || (s.Identity == "" && old.GetClass().GetIdentity())
	o.IdentityStrict = identity && (s.IdentityStrict == "on" || (s.IdentityStrict == "" &&
		old.GetClass().GetIdentityStrict()))
	if s.IdentityStrict == "on" && !identity {
		return nil, fmt.Errorf("identity: strict needs the option identity (-identity on)")
	}
	if old != nil {
		keep := func(name string, given bool) {
			if !given {
				o.Keep = append(o.Keep, name)
			}
		}
		keep("max_instances", s.MaxInstances != 0)
		keep("token_lifetime_ms", s.TokenLifetime != 0)
		keep("identity", s.Identity != "")
		for _, f := range []string{"k8s_cluster_id", "k8s_namespace", "k8s_service_account", "k8s_service_account_uid"} {
			keep(f, k8s || s.NoK8s)
		}
	}
	return o, nil
}

// WorkloadClassRemoveOp returns the removal of a class (it revokes its instances).
func (c *Client) WorkloadClassRemoveOp(ctx context.Context, name string) (*raftv1.Operation, error) {
	w, err := c.mustWorkloadClass(ctx, name)
	if err != nil {
		return nil, err
	}
	return Op(&raftv1.RemoveWorkloadClass{ClassId: w.GetClass().GetId()}), nil
}

// WorkloadStateOp returns the suspend (state suspended) or the resume (active) of a class.
func (c *Client) WorkloadStateOp(ctx context.Context, name, state string) (*raftv1.Operation, error) {
	w, err := c.mustWorkloadClass(ctx, name)
	if err != nil {
		return nil, err
	}
	return Op(&raftv1.SetWorkloadClassState{ClassId: w.GetClass().GetId(), State: state}), nil
}

// NewWorkloadToken makes the value of a token of the class here and keeps it in the token directory (as
// NewJoinToken): the join text comes after the token exists (JoinTextFor with the ID). It returns the operation and
// the value.
func (c *Client) NewWorkloadToken(ctx context.Context, class, instance string, uses uint32, valid time.Duration) (*raftv1.CreateWorkloadToken, string, error) {
	w, err := c.mustWorkloadClass(ctx, class)
	if err != nil {
		return nil, "", err
	}
	if uses == 0 {
		uses = 1
	}
	// S-642: the checks of the server before the value is written (a refused token leaves no file).
	life := DefaultWorkloadTokenLifetime
	if ms := w.GetClass().GetTokenLifetimeMs(); ms > 0 {
		life = time.Duration(ms) * time.Millisecond
	}
	if valid == 0 {
		valid = life
	}
	switch {
	case uses > MaxWorkloadTokenUses:
		return nil, "", fmt.Errorf("the uses: 1 to %d", MaxWorkloadTokenUses)
	case valid < 0 || valid > life:
		return nil, "", fmt.Errorf("the validity %s: at most the token lifetime of the class (%s)", valid, life)
	case instance != "" && !dnsLabel.MatchString(instance):
		return nil, "", fmt.Errorf("the instance %q is not a DNS label", instance)
	}
	value, err := joindesc.NewWorkloadToken(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	id, err := c.NewID(ids.WorkloadToken)
	if err != nil {
		return nil, "", err
	}
	h := sha256.Sum256([]byte(value))
	expires := c.Now().Add(valid)
	if err := saveToken(id, value, expires); err != nil {
		return nil, "", err
	}
	return &raftv1.CreateWorkloadToken{Id: id, ClassId: w.GetClass().GetId(), Hash: h[:],
		ProofPubkey: joindesc.TokenProofKey(value).Public().Key, Instance: instance, MaxUses: uses,
		ExpiresMs: expires.UnixMilli()}, value, nil
}

// WorkloadTokenRevokeOp returns the revocation of an open token of the class.
func (c *Client) WorkloadTokenRevokeOp(ctx context.Context, class, token string) (*raftv1.Operation, error) {
	w, err := c.mustWorkloadClass(ctx, class)
	if err != nil {
		return nil, err
	}
	for _, t := range w.GetTokens() {
		if t.GetId() == token {
			return Op(&raftv1.RevokeWorkloadToken{TokenId: token}), nil
		}
	}
	return nil, fmt.Errorf("no open token %s of the class %s", token, class)
}

// WorkloadClassText is the summary of a class in one line.
func WorkloadClassText(w *apiv1.WorkloadClassInfo) string {
	c := w.GetClass()
	life := DefaultWorkloadTokenLifetime
	if ms := c.GetTokenLifetimeMs(); ms > 0 {
		life = time.Duration(ms) * time.Millisecond
	}
	s := fmt.Sprintf("profile %s, %d of %d instances, %d open tokens (at most %s), %s", w.GetProfile(),
		w.GetInstances(), c.GetMaxInstances(), len(w.GetTokens()), life, w.GetState())
	if c.GetIdentity() {
		s += ", identity of the caller"
		if c.GetIdentityStrict() {
			s += ", " + StrictText
		}
		// Plan 74 step f: the effective identity (empty from a server node of an older release).
		if id := IdentityText(IdentityKindWorkload, WorkloadIdentityStatus(w)); id != "" {
			s += " " + id
		}
	}
	if w.GetK8SCluster() != "" {
		s += fmt.Sprintf(", Kubernetes %s/%s/%s", w.GetK8SCluster(), c.GetK8SNamespace(), c.GetK8SServiceAccount())
	}
	return s
}

// WorkloadClassJoin makes the join text of a workload class with a Kubernetes ServiceAccount (plan 73 §14): the
// instances join with their ServiceAccount token, so the text has no token. A class without a cluster has no join
// text: its instances join with a token of the class (NewWorkloadToken).
func (c *Client) WorkloadClassJoin(ctx context.Context, class string, valid time.Duration) (string, error) {
	var resp *connect.Response[apiv1.MakeJoinDescriptorResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.MakeJoinDescriptor(ctx, connect.NewRequest(&apiv1.MakeJoinDescriptorRequest{WorkloadClass: class,
			ValidMs: valid.Milliseconds()}))
		return err
	})
	if err != nil {
		return "", err
	}
	return resp.Msg.GetText(), nil
}
