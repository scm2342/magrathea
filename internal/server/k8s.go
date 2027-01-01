package server

// Kubernetes Services (release 0.47, plan 56, ADR-0085): the K8sService of the operator of a cluster and of the
// proxies of its Services. The callers authenticate with their ServiceAccount tokens (plan 56 §5); the state machine
// and the signer check again what they need.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/k8stoken"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

type k8sService struct{ s *Server }

// k8sState is the memory of the node for the clusters: the used tokens, and the last key report of each cluster.
type k8sState struct {
	replay  k8stoken.Replay
	mu      sync.Mutex
	reports map[string]K8sKeyReport // by cluster ID
}

// K8sKeyReport is the last report of the key IDs of a cluster by its operator (plan 56 §5.1).
type K8sKeyReport struct {
	At       time.Time
	Unpinned []string // the key IDs of the cluster that the cluster object does not pin
	Unused   []string // the pinned key IDs that the cluster does not have
}

// K8sKeyReport returns the last key report of the cluster to this node (false: none).
func (s *Server) K8sKeyReport(cluster string) (K8sKeyReport, bool) {
	s.k8s.mu.Lock()
	defer s.k8s.mu.Unlock()
	r, ok := s.k8s.reports[cluster]
	return r, ok
}

// k8sSessionLife is the longest session of an operator (plan 56 §5.3).
const k8sSessionLife = time.Hour

// k8sQuerySkew is the largest difference of the time of a query of the operator from the time of the node.
const k8sQuerySkew = 5 * time.Minute

// k8sSourceLimit counts a refused call of a source (S-340 of SR-2026-12-15): only refused calls count, so that a pod
// with bad tokens does not stop a valid caller behind the same address. Over the limit, the answer is
// ResourceExhausted.
func (s *Server) k8sSourceLimit(peer string, err error) error {
	if wait := s.limits.k8sSource.Allow(sourceKey(peer), s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("k8s_source").Inc()
		return tooMany(wait)
	}
	return err
}

// k8sClusterLimit is the rate limit of the calls of the operator of a cluster on this node.
func (s *Server) k8sClusterLimit(cluster string) error {
	if wait := s.limits.k8sCluster.Allow(cluster, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("k8s_cluster").Inc()
		return tooMany(wait)
	}
	return nil
}

// k8sTokenError is the answer to a refused token of a cluster (S-341, S-348): a metric for each one; an audit event
// with a limit for each cluster (10 in an hour); a token of a key that the cluster object does not pin is an alert
// (plan 56 §5.1: the cluster rotated its keys without the admin), with the same limit. The refusal counts for the
// source.
func (s *Server) k8sTokenError(ctx context.Context, cluster, peer string, code connect.Code, err error) error {
	s.metrics.k8sRefused.WithLabelValues(cluster).Inc()
	unknown := errors.Is(err, k8stoken.ErrUnknownKey)
	kind := auditK8sRefused
	if unknown {
		kind = auditK8sUnknownKey
	}
	if s.limits.k8sAudit.Allow(cluster+"/"+kind, s.cfg.Now()) == 0 {
		if unknown {
			s.log.Warn("alert: a Kubernetes token with a key that is not pinned", "cluster", cluster, "source", peer)
			s.metrics.alerts.WithLabelValues("k8s_unknown_key").Inc()
		}
		s.audit(ctx, "source:"+sourceKey(peer), kind, cluster, map[string]any{"reason": err.Error()})
	}
	return s.k8sSourceLimit(peer, connect.NewError(code, fmt.Errorf("the ServiceAccount token: %w", err)))
}

// k8sBind is the binding of a used token on the node (S-350): the same token with the same key again is a retry.
func k8sBind(kind string, key []byte) []byte { return append([]byte(kind+"\x00"), key...) }

// Login gives the operator a session for its key (plan 56 §5.3): only the ServiceAccount of the operator of the
// cluster object.
func (k *k8sService) Login(ctx context.Context, req *connect.Request[apiv1.K8SServiceLoginRequest]) (*connect.Response[apiv1.K8SServiceLoginResponse], error) {
	s := k.s
	if len(req.Msg.GetPublicKey()) != 32 {
		return nil, s.k8sSourceLimit(req.Peer().Addr, invalid("public_key: an Ed25519 key of 32 bytes"))
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	c, err := fsm.K8sClusterOf(ctx, s.cfg.State, req.Msg.GetClusterId())
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, s.k8sSourceLimit(req.Peer().Addr, connect.NewError(connect.CodeNotFound, errors.New("no cluster with this ID")))
	}
	keys, err := k8stoken.ParseJWKS(c.GetJwks())
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	claims, err := k8stoken.Verify(req.Msg.GetToken(), k8stoken.Expect{Issuer: c.GetIssuer(), Audience: c.GetAudience(),
		Keys: keys}, now)
	if err != nil {
		return nil, s.k8sTokenError(ctx, c.GetId(), req.Peer().Addr, connect.CodeUnauthenticated, err)
	}
	if claims.Namespace+"/"+claims.ServiceAccount != c.GetOperator() {
		return nil, s.k8sTokenError(ctx, c.GetId(), req.Peer().Addr, connect.CodePermissionDenied,
			errors.New("not of the ServiceAccount of the operator"))
	}
	if !s.k8s.replay.UseFor(claims, k8sBind("session", req.Msg.GetPublicKey()), now) {
		return nil, s.k8sTokenError(ctx, c.GetId(), req.Peer().Addr, connect.CodeUnauthenticated,
			errors.New("used before for another key"))
	}
	if err := s.k8sClusterLimit(c.GetId()); err != nil {
		return nil, err
	}
	id, err := ids.New(ids.Session, now)
	if err != nil {
		return nil, err
	}
	sess := &signv1.K8SSession{Version: 1, SessionId: id, NetworkId: n.id, ClusterId: c.GetId(),
		PublicKey: req.Msg.GetPublicKey(), IssuerNodeId: s.cfg.NodeID, IssuedMs: now.UnixMilli(),
		ExpiresMs: now.Add(k8sSessionLife).UnixMilli(), Pod: claims.Namespace + "/" + claims.Pod, PodUid: claims.PodUID,
		KubernetesNode: claims.Node}
	// S-333: the signer checks the token against the entitlement of the cluster before it signs the session.
	signed, err := s.attestK8s(ctx, statemodel.KindK8sCluster, c.GetId(), req.Msg.GetToken(), sess)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, "k8s:"+c.GetName()+"/"+c.GetOperator(), auditK8sLogin, c.GetId(), map[string]any{"pod": sess.GetPod(),
		"kubernetes_node": claims.Node, "source": req.Peer().Addr})
	return connect.NewResponse(&apiv1.K8SServiceLoginResponse{Session: signed}), nil
}

// k8sSession checks the session of an operator and the signature of its key on the body (purpose).
func (s *Server) k8sSession(ctx context.Context, peer string, session, body *signv1.Signed, purpose sign.Purpose,
	limit func(cluster string) error) (*signv1.K8SSession, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	sess, err := fsm.VerifyK8sSession(ctx, s.cfg.State, n.id, session, s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, s.k8sSourceLimit(peer, connect.NewError(connect.CodeUnauthenticated, err))
	}
	if err := sign.VerifyAll(purpose, body, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: sess.GetPublicKey()}); err != nil {
		return nil, s.k8sSourceLimit(peer, connect.NewError(connect.CodeUnauthenticated,
			fmt.Errorf("the signature of the session key: %w", err)))
	}
	if err := limit(sess.GetClusterId()); err != nil {
		return nil, err
	}
	return sess, nil
}

// k8sNamesLimit is the second rate limit of a cluster on this node: the requests that change only the names of a
// publication (plan 59 §3.1).
func (s *Server) k8sNamesLimit(cluster string) error {
	if wait := s.limits.k8sNames.Allow(cluster, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("k8s_names").Inc()
		return tooMany(wait)
	}
	return nil
}

// k8sNamesOnly reports whether a request changes only the extra names of the applied publication.
func (s *Server) k8sNamesOnly(ctx context.Context, r *raftv1.K8SRequest) bool {
	p := r.GetPublish()
	if p == nil {
		return false
	}
	var raw []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT request FROM k8s_publications WHERE id = ?`, p.GetId()).Scan(&raw); err != nil {
		return false
	}
	old := &raftv1.PublishService{}
	if proto.Unmarshal(raw, old) != nil || proto.Equal(old, p) {
		return false
	}
	a, b := proto.CloneOf(old), proto.CloneOf(p)
	a.Names, b.Names = nil, nil
	return proto.Equal(a, b)
}

// GetCluster returns the cluster object and the publications of the cluster of the session, and records the report of
// the key IDs of the cluster (plan 56 §5.1).
func (k *k8sService) GetCluster(ctx context.Context, req *connect.Request[apiv1.K8SServiceGetClusterRequest]) (*connect.Response[apiv1.K8SServiceGetClusterResponse], error) {
	s := k.s
	sess, err := s.k8sSession(ctx, req.Peer().Addr, req.Msg.GetSession(), req.Msg.GetQuery(), sign.PurposeK8sQuery,
		s.k8sClusterLimit)
	if err != nil {
		return nil, err
	}
	q := &apiv1.K8SClusterQuery{}
	if err := proto.Unmarshal(req.Msg.GetQuery().GetBody(), q); err != nil {
		return nil, invalid("malformed query")
	}
	now := s.cfg.Now()
	switch {
	case q.GetVersion() != 1:
		return nil, invalid(fmt.Sprintf("query version %d", q.GetVersion()))
	case q.GetNetworkId() != sess.GetNetworkId() || q.GetClusterId() != sess.GetClusterId():
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the query is for another network or cluster"))
	case now.Sub(time.UnixMilli(q.GetTimeMs())).Abs() > k8sQuerySkew:
		return nil, invalid("the time of the query is more than 5 minutes from the time of the node")
	case len(q.GetKeyIds()) > k8stoken.MaxKeys ||
		slices.ContainsFunc(q.GetKeyIds(), func(id string) bool { return len(id) > maxK8sKeyID || textsafe.Has(id) }):
		// S-349: the report stays in memory; a cluster has at most 16 keys (ParseJWKS).
		return nil, invalid(fmt.Sprintf("at most %d key IDs of at most %d bytes, without control characters",
			k8stoken.MaxKeys, maxK8sKeyID)) // S-353: also not for the terminal of an admin
	}
	c, err := fsm.K8sClusterOf(ctx, s.cfg.State, sess.GetClusterId())
	if err != nil || c == nil {
		return nil, cmpErr(err, connect.NewError(connect.CodeNotFound, errors.New("the cluster was removed")))
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.K8SServiceGetClusterResponse{Cluster: c, Zone: n.zone}
	if len(q.GetKeyIds()) > 0 { // a query without key IDs keeps the last report
		s.k8sKeyReport(c, q.GetKeyIds(), resp)
	}
	if resp.Publications, err = s.k8sPublications(ctx, c.GetId()); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT namespace, service, reason, source FROM (`+qK8sPending+`)
		ORDER BY namespace, service, source`, c.GetId())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		p := &apiv1.K8SPendingRequest{}
		if err := rows.Scan(&p.Namespace, &p.Service, &p.Reason, &p.SourceNamespace); err != nil {
			return nil, err
		}
		resp.Pending = append(resp.Pending, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if resp.Manifests, err = s.manifests(ctx, 0); err != nil { // S-338
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// qK8sPending are the requests of a cluster (?1) that wait for a person: a whole request (k8s_pending), and the names
// of one source namespace (plan 59 §3.7).
const qK8sPending = `SELECT namespace, service, reason, request, '' AS source FROM k8s_pending WHERE cluster_id = ?1
	UNION ALL SELECT p.namespace, p.service, 'NamePending', w.request, w.source_namespace FROM k8s_pending_names w
		JOIN k8s_publications p ON p.id = w.publication_id WHERE p.cluster_id = ?1`

// maxK8sKeyID is the maximum length of a key ID in the key report of an operator (S-349).
const maxK8sKeyID = 128

// k8sKeyReport compares the key IDs that the operator reported with the pinned keys and keeps the report in memory
// (plan 56 §5.1).
func (s *Server) k8sKeyReport(c *raftv1.PutK8SCluster, ids []string, resp *apiv1.K8SServiceGetClusterResponse) {
	now := s.cfg.Now()
	pinned := k8stoken.KeyIDs(c.GetJwks())
	for _, id := range ids {
		if !slices.Contains(pinned, id) && !slices.Contains(resp.UnpinnedKeyIds, id) {
			resp.UnpinnedKeyIds = append(resp.UnpinnedKeyIds, id)
		}
	}
	for _, id := range pinned {
		if !slices.Contains(ids, id) {
			resp.UnusedPinnedKeyIds = append(resp.UnusedPinnedKeyIds, id)
		}
	}
	if len(resp.UnpinnedKeyIds) > 0 {
		s.log.Warn("the Kubernetes cluster has a signing key that is not pinned", "cluster", c.GetName(),
			"keys", strings.Join(resp.UnpinnedKeyIds, ","))
		s.metrics.alerts.WithLabelValues("k8s_unpinned_key").Inc()
	}
	s.k8s.mu.Lock()
	if s.k8s.reports == nil {
		s.k8s.reports = map[string]K8sKeyReport{}
	}
	s.k8s.reports[c.GetId()] = K8sKeyReport{At: now, Unpinned: resp.UnpinnedKeyIds, Unused: resp.UnusedPinnedKeyIds}
	s.k8s.mu.Unlock()
}

// k8sActor is the actor of an audit event of a cluster: k8s:<cluster name>/<who> (the ID when the name is not there).
func (s *Server) k8sActor(ctx context.Context, cluster, who string) string {
	name := cluster
	_ = s.cfg.State.QueryRowContext(ctx, `SELECT name FROM k8s_clusters WHERE id = ?`, cluster).Scan(&name)
	return "k8s:" + name + "/" + who
}

// cmpErr returns err, or other when err is nil.
func cmpErr(err, other error) error {
	if err != nil {
		return err
	}
	return other
}

// k8sPublications returns the publications of a cluster, sorted by namespace and Service.
func (s *Server) k8sPublications(ctx context.Context, cluster string) ([]*apiv1.K8SPublication, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT p.id, p.request, coalesce(x.device_id, ''), x.host_number
		FROM k8s_publications p JOIN k8s_proxies x ON x.publication_id = p.id AND x.replica = 0
		WHERE p.cluster_id = ? ORDER BY p.namespace, p.service`, cluster)
	if err != nil {
		return nil, err
	}
	type row struct {
		id      string
		request []byte
		device  string
		host    uint32
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.request, &r.device, &r.host); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var snap *snapshot
	if len(list) > 0 {
		if snap, err = s.config(ctx); err != nil {
			return nil, err
		}
	}
	var out []*apiv1.K8SPublication
	for _, r := range list {
		p := &apiv1.K8SPublication{Publication: &raftv1.PublishService{}, DeviceId: r.device}
		p.Identity, p.IdentityWaits = snap.k8sIdentityOf(r.id) // plan 66 §4
		if st, ok := snap.k8sIdentity[r.id]; ok {              // plan 77 §4.3: the mode, its reason, the end of the warm-up
			p.IdentityMode, p.IdentityModeReason, p.IdentityCertFromMs = st.mode, st.modeReason, st.certFrom
		}
		if err := proto.Unmarshal(r.request, p.Publication); err != nil {
			return nil, err
		}
		a4, a6, err := statemodel.HostAddrs(n.cidr4, n.cidr6, r.host)
		if err != nil {
			return nil, err
		}
		p.Address4, p.Address6 = a4.String(), a6.String()
		names, err := column(ctx, s.cfg.State, `SELECT name || '.' || ? FROM k8s_names WHERE publication_id = ? ORDER BY name`,
			n.zone, r.id)
		if err != nil {
			return nil, err
		}
		p.Names = names
		if p.NameResults, err = k8sNameResults(ctx, s.cfg.State, r.id); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// k8sNameResults returns the result of each extra name of a publication (plan 59 §3.7).
func k8sNameResults(ctx context.Context, q querier, pub string) ([]*apiv1.K8SNameResult, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, source_kind, source_namespace, source_object, result, reason FROM
		k8s_name_results WHERE publication_id = ? ORDER BY name`, pub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.K8SNameResult
	for rows.Next() {
		n := &raftv1.K8SExtraName{}
		r := &apiv1.K8SNameResult{Name: n}
		if err := rows.Scan(&n.Name, &n.SourceKind, &n.SourceNamespace, &n.SourceObject, &r.Result, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for _, r := range out {
		if strings.HasPrefix(r.GetName().GetName(), "*.") && r.GetResult() == "applied" {
			w, err := withoutWildcard(ctx, q)
			if err != nil {
				return nil, err
			}
			r.WithoutWildcard = w
		}
	}
	return out, nil
}

// Submit gives a request of the operator to the cluster (K8S_REQUEST, plan 56 §6). The state machine checks the
// session, the signature, the order of the requests and the scope of the cluster again.
func (k *k8sService) Submit(ctx context.Context, req *connect.Request[apiv1.K8SServiceSubmitRequest]) (*connect.Response[apiv1.K8SServiceSubmitResponse], error) {
	s := k.s
	r := &raftv1.K8SRequest{}
	if err := proto.Unmarshal(req.Msg.GetRequest().GetBody(), r); err != nil {
		return nil, s.k8sSourceLimit(req.Peer().Addr, invalid("malformed request"))
	}
	limit := s.k8sClusterLimit
	if s.k8sNamesOnly(ctx, r) {
		limit = s.k8sNamesLimit
	}
	sess, err := s.k8sSession(ctx, req.Peer().Addr, req.Msg.GetSession(), req.Msg.GetRequest(), sign.PurposeK8sRequest, limit)
	if err != nil {
		return nil, err
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_K8S_REQUEST,
		&raftv1.K8SRequestCommand{Session: req.Msg.GetSession(), Request: req.Msg.GetRequest(), TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		return nil, err
	}
	if err := s.apply(ctx, entry); err != nil {
		return nil, err
	}
	actor := s.k8sActor(ctx, sess.GetClusterId(), sess.GetPod())
	switch ch := r.GetChange().(type) {
	case *raftv1.K8SRequest_Publish:
		s.audit(ctx, actor, auditK8sPublished, ch.Publish.GetId(), publishedDetails(ch.Publish))
	case *raftv1.K8SRequest_Unpublish:
		s.audit(ctx, actor, auditK8sUnpublished, ch.Unpublish.GetPublicationId(), nil)
	}
	return connect.NewResponse(&apiv1.K8SServiceSubmitResponse{}), nil
}

// publishedDetails returns the details of the audit event k8s.published (plan 59 §8): the namespace, the Service, the
// source namespace, and the names with their sources. The details always fit into fsm.MaxAuditDetails (S-458): with
// many names, the event has the number of the names, the SHA-256 of the full list (one name in each line, in the
// order of the request) and the first names that fit (names_cut).
func publishedDetails(o *raftv1.PublishService) map[string]any {
	details := map[string]any{"namespace": o.GetNamespace(), "service": o.GetService()}
	if o.GetSourceNamespace() != "" {
		details["source_namespace"] = o.GetSourceNamespace()
	}
	if len(o.GetNames()) == 0 {
		return details
	}
	var all []string
	for _, n := range o.GetNames() {
		all = append(all, n.GetName()+" ("+n.GetSourceKind()+" "+n.GetSourceNamespace()+"/"+n.GetSourceObject()+")")
	}
	details["names"] = all
	if b, err := json.Marshal(details); err == nil && len(b) <= fsm.MaxAuditDetails {
		return details
	}
	sum := sha256.Sum256([]byte(strings.Join(all, "\n")))
	details["names_total"] = len(all)
	details["names_sha256"] = hex.EncodeToString(sum[:])
	details["names_cut"] = true
	var fit []string
	for _, n := range all {
		details["names"] = append(fit, n)
		if b, err := json.Marshal(details); err != nil || len(b) > fsm.MaxAuditDetails {
			break
		}
		fit = append(fit, n)
	}
	details["names"] = fit
	return details
}

// EnrollProxy gives the device of a publication the keys of its proxy and issues its certificate (plan 56 §5.4,
// §5.5). The first enrollment makes the device and needs the quorum; a later one, without quorum, goes into the local
// queue: the signer issues with the signed entitlement of the publication and the token.
func (k *k8sService) EnrollProxy(ctx context.Context, req *connect.Request[apiv1.K8SServiceEnrollProxyRequest]) (*connect.Response[apiv1.K8SServiceEnrollProxyResponse], error) {
	s := k.s
	m := req.Msg
	if len(m.GetNebulaPubkey()) != 32 || sign.CheckDeviceKey(m.GetSigningPubkey()) != nil {
		return nil, s.k8sSourceLimit(req.Peer().Addr,
			invalid("public keys: need an X25519 Nebula key and an Ed25519 or P-256 signing key"))
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	x, err := fsm.K8sProxyExpect(ctx, s.cfg.State, n.id, m.GetPublicationId())
	if err != nil {
		return nil, err
	}
	if x == nil {
		return nil, s.k8sSourceLimit(req.Peer().Addr, connect.NewError(connect.CodeNotFound,
			errors.New("no publication with this ID")))
	}
	now := s.cfg.Now()
	claims, err := x.Check(m.GetToken(), now)
	if err != nil {
		return nil, s.k8sTokenError(ctx, x.Cluster, req.Peer().Addr, connect.CodeUnauthenticated, err)
	}
	// S-350: the same token with the same keys again is a retry (a failed enrollment does not use the token).
	if !s.k8s.replay.UseFor(claims, k8sBind("proxy", m.GetNebulaPubkey()), now) {
		return nil, s.k8sTokenError(ctx, x.Cluster, req.Peer().Addr, connect.CodeUnauthenticated,
			errors.New("used before for another key"))
	}
	if wait := s.limits.k8sEnroll.Allow(m.GetPublicationId(), now); wait > 0 {
		s.metrics.limited.WithLabelValues("k8s_enroll").Inc()
		return nil, tooMany(wait) // the operator shows the condition EnrollLimited
	}
	var device string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT coalesce(device_id, '') FROM k8s_proxies WHERE publication_id = ?
		AND replica = 0`, m.GetPublicationId()).Scan(&device); err != nil {
		return nil, err
	}
	first := device == ""
	if first {
		if device, err = ids.New(ids.Device, now); err != nil {
			return nil, err
		}
	}
	// S-331: the command has the statement of the signer, not the token.
	statement, err := s.attestK8s(ctx, statemodel.KindK8sProxy, m.GetPublicationId(), m.GetToken(), &signv1.K8SEnrollment{
		Version: 1, NetworkId: n.id, NodeId: s.cfg.NodeID, PublicationId: m.GetPublicationId(),
		NebulaPubkey: m.GetNebulaPubkey(), SigningPubkey: m.GetSigningPubkey(), TokenHash: claims.Hash[:],
		TokenIatMs: claims.IssuedAt.UnixMilli(), TokenExpMs: claims.Expiry.UnixMilli(), Namespace: claims.Namespace,
		ServiceAccount: claims.ServiceAccount, ServiceAccountUid: claims.ServiceAccountUID, Pod: claims.Pod,
		PodUid: claims.PodUID, KubernetesNode: claims.Node, TimeMs: now.UnixMilli()})
	if err != nil {
		return nil, err
	}
	p := &raftv1.EnrollK8SProxy{TimeMs: now.UnixMilli(), PublicationId: m.GetPublicationId(), DeviceId: device,
		NebulaPubkey: m.GetNebulaPubkey(), SigningPubkey: m.GetSigningPubkey(), Enrollment: statement}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_ENROLL_K8S_PROXY, p)
	if err != nil {
		return nil, err
	}
	queued := false
	if err := s.apply(ctx, entry); connect.CodeOf(err) == connect.CodeUnavailable && !first {
		// Question 469: a restart without quorum. The cluster gets the new keys when the quorum is back.
		if _, err := s.cfg.Local.ExecContext(ctx, `INSERT INTO local_queue (command_type, payload, created_ms) VALUES (?, ?, ?)`,
			int64(raftv1.CommandType_COMMAND_TYPE_ENROLL_K8S_PROXY), entry, now.UnixMilli()); err != nil {
			return nil, err
		}
		s.metrics.queued.Inc()
		queued = true
	} else if err != nil {
		return nil, err
	}
	pem, statement, err := s.issueK8sProxy(ctx, m.GetPublicationId(), device, m.GetNebulaPubkey(), m.GetSigningPubkey(),
		m.GetToken())
	if err != nil {
		return nil, err
	}
	manifests, err := s.manifests(ctx, 0)
	if err != nil {
		return nil, err
	}
	snap, err := s.config(ctx)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, s.k8sActor(ctx, x.Cluster, claims.Namespace+"/"+claims.ServiceAccount), auditK8sEnrolled, device,
		map[string]any{"publication": m.GetPublicationId(), "pod": claims.Namespace + "/" + claims.Pod,
			"kubernetes_node": claims.Node, "source": req.Peer().Addr, "queued": queued,
			"verification_code": s.verificationCode(ctx, m.GetNebulaPubkey(), m.GetSigningPubkey())})
	return connect.NewResponse(&apiv1.K8SServiceEnrollProxyResponse{DeviceId: device, OperationalCert: pem, Manifests: manifests,
		Config: snap.bundles[device], Queued: queued, ServiceidKey: statement}), nil
}

// attestK8s gets the statement of a token from the signer (S-331, S-333): the session of an operator (kind
// k8s-cluster, subject: the cluster) or the enrollment of a proxy (kind k8s-proxy, subject: the publication), with
// the manifest chain and the signatures of the voters on the entitlement of the subject.
func (s *Server) attestK8s(ctx context.Context, kind, subject, token string, body proto.Message) (*signv1.Signed, error) {
	proof, err := s.proof(ctx, kind, subject)
	if err != nil {
		return nil, err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, err
	}
	r := &signerv1.AttestK8SRequest{Token: token, Manifests: proof.Manifests, Entitlements: proof.Entitlements}
	switch body.(type) {
	case *signv1.K8SSession:
		r.Session = raw
	default:
		r.Enrollment = raw
	}
	attest := s.cfg.AttestK8s
	if attest == nil {
		if s.cfg.NodeKey == nil {
			return nil, errors.New("this server node has no signer for the statements of Kubernetes tokens")
		}
		attest = signer.NewLocalAttest(s.cfg.NodeKey)
	}
	signed, err := attest(r)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("the signer: %w", err))
	}
	return signed, nil
}

// issueK8sProxy issues the certificate of the proxy of a publication for the key: the certificate of the signed
// entitlement of the publication, with the token for the signer (kind k8s-proxy), and the statement of the signing
// key (plan 66 §5; nil: none).
func (s *Server) issueK8sProxy(ctx context.Context, pub, device string, key, signing []byte, token string) ([]byte, *signv1.Signed, error) {
	var state string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT state FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&state); err != nil {
		return nil, nil, err
	}
	if state != "active" {
		return nil, nil, connect.NewError(connect.CodeUnavailable, errors.New("this server node was removed from the network"))
	}
	if local, err := s.locallyRevoked(ctx); err != nil {
		return nil, nil, err
	} else if local[device] {
		return nil, nil, errLocallyRevoked(device)
	}
	e, err := statemodel.Entitlement(ctx, s.cfg.State, pub)
	if err != nil {
		return nil, nil, err
	}
	if e == nil {
		return nil, nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the device of the publication is not active"))
	}
	var networks []netip.Prefix
	for _, p := range e.GetNetworks() {
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, nil, err
		}
		networks = append(networks, pr)
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := s.cfg.Now()
	proof, err := s.proof(ctx, statemodel.KindK8sProxy, pub)
	if err != nil {
		return nil, nil, err
	}
	proof.K8sToken = token
	// The signer binds the token to the Nebula key and the signing key (plan 66 §5): always the signing key; the
	// field service only after the gate (no statement before), and only when a namespace entry permits the identity
	// for the publication (S-529).
	service := e.GetK8SService()
	if service != "" {
		if ok, err := s.identityPermitted(ctx, pub); err != nil {
			return nil, nil, err
		} else if !ok {
			service = ""
		}
	}
	proof.ServiceID = &pki.ServiceIDRequest{SigningPubkey: signing, Service: service, PublicationID: pub}
	lifetime := min(time.Duration(e.GetMaxLifetimeMs())*time.Millisecond, ca.Certificate().NotAfter().Sub(now)-time.Minute)
	// The view: the key epoch of the device (also with the queued keys), and its limits (plan 68 §4.2: a proxy is a
	// service device without a limit by default; a limit of its profile caps the certificate).
	view, err := s.view(ctx)
	if err != nil {
		return nil, nil, err
	}
	idle, err := accessOf(ctx, view, device)
	if err != nil {
		return nil, nil, err
	}
	c, err := issueCert(ca, pki.HostCertRequest{Name: e.GetName(), Networks: networks, Groups: e.GetGroups(), PublicKey: key,
		Lifetime: lifetime, Proof: proof}, now, idle)
	if err != nil {
		s.metrics.certs.WithLabelValues("operational", "error").Inc()
		return nil, nil, fmt.Errorf("issue the certificate of the proxy of %s: %w", pub, err)
	}
	s.metrics.certs.WithLabelValues("operational", "ok").Inc()
	pem, err := c.MarshalPEM()
	if err != nil {
		return nil, nil, err
	}
	var epoch uint64
	if err := view.QueryRowContext(ctx, `SELECT key_epoch FROM devices WHERE id = ?`, device).Scan(&epoch); err != nil {
		return nil, nil, err
	}
	if err := s.recordIssued(ctx, device, epoch, "operational", e.GetGroups(), proof.Line, c.Fingerprint, c.NotBefore(),
		c.NotAfter(), now); err != nil {
		return nil, nil, err
	}
	return pem, s.serviceIDKey(ctx, proof, c, key), nil
}

// ListK8SClusters returns the Kubernetes clusters, their publications, the waiting requests, the key report of this
// node, and the values of the Helm chart (release 0.47, plan 56 §4).
func (a *adminService) ListK8SClusters(ctx context.Context, _ *connect.Request[apiv1.ListK8SClustersRequest]) (*connect.Response[apiv1.ListK8SClustersResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListK8SClustersResponse{NetworkId: n.id}
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&resp.Fingerprint); err != nil {
		return nil, err
	}
	if m, err := s.CurrentManifest(ctx); err == nil {
		for _, node := range m.GetNodes() {
			resp.Endpoints = append(resp.Endpoints, node.GetApiEndpoints()...)
			if h := node.GetTlsSpkiHash(); len(h) > 0 {
				resp.Pins = append(resp.Pins, h)
			}
		}
	}
	if len(resp.Endpoints) == 0 {
		resp.Endpoints = s.apiEndpoints(ctx)
	}
	ids, err := column(ctx, s.cfg.State, `SELECT id FROM k8s_clusters ORDER BY name`)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		c, err := fsm.K8sClusterOf(ctx, s.cfg.State, id)
		if err != nil || c == nil {
			return nil, cmpErr(err, connect.NewError(connect.CodeAborted, errors.New("the cluster changed")))
		}
		info := &apiv1.K8SClusterInfo{Cluster: c}
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT coalesce((SELECT name FROM profiles WHERE id = ?), '')`,
			c.GetProfileId()).Scan(&info.Profile); err != nil {
			return nil, err
		}
		if info.Publications, err = s.k8sPublications(ctx, id); err != nil {
			return nil, err
		}
		for _, p := range info.Publications {
			if p.GetDeviceId() != "" {
				if p.LastSeenMs, _, err = s.presenceOf(ctx, p.GetDeviceId()); err != nil {
					return nil, err
				}
			}
		}
		rows, err := s.cfg.State.QueryContext(ctx, `SELECT namespace, service, reason, request, source FROM (`+
			qK8sPending+`) ORDER BY namespace, service, source`, id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			p := &apiv1.K8SPendingRequest{Request: &raftv1.PublishService{}}
			var req []byte
			if err := rows.Scan(&p.Namespace, &p.Service, &p.Reason, &req, &p.SourceNamespace); err != nil {
				rows.Close()
				return nil, err
			}
			if err := proto.Unmarshal(req, p.Request); err != nil {
				rows.Close()
				return nil, err
			}
			info.Pending = append(info.Pending, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if r, ok := s.K8sKeyReport(id); ok {
			info.ReportMs, info.UnpinnedKeyIds, info.UnusedPinnedKeyIds = r.At.UnixMilli(), r.Unpinned, r.Unused
		}
		resp.Clusters = append(resp.Clusters, info)
	}
	return connect.NewResponse(resp), nil
}
