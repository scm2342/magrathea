package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/k8stoken"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// EnrollWorkload enrolls an instance of a workload class with a class token (plan 73 §3, §13). The node checks the
// signatures, the token and the rate limits before the log; the state machine checks all of it again. The
// enrollment needs quorum (DR-3): no node queues it.
func (e *enrollService) EnrollWorkload(ctx context.Context, req *connect.Request[apiv1.EnrollWorkloadRequest]) (*connect.Response[apiv1.EnrollWorkloadResponse], error) {
	var resp *connect.Response[apiv1.EnrollWorkloadResponse]
	err := e.s.limitedEnroll(ctx, req.Peer().Addr, func() (err error) {
		resp, err = e.s.enrollWorkload(ctx, req.Msg, req.Peer().Addr)
		return err
	})
	return resp, err
}

func (s *Server) enrollWorkload(ctx context.Context, req *apiv1.EnrollWorkloadRequest, peer string) (*connect.Response[apiv1.EnrollWorkloadResponse], error) {
	signed := req.GetBody()
	b := &apiv1.WorkloadEnrollBody{}
	if err := proto.Unmarshal(signed.GetBody(), b); err != nil {
		return nil, invalid("malformed enrollment body")
	}
	if sign.CheckDeviceKey(b.GetSigningPubkey()) != nil || len(b.GetNebulaPubkey()) != 32 {
		return nil, invalid("public keys: need an Ed25519 or P-256 signing key and an X25519 Nebula key")
	}
	if err := sign.VerifyAll(sign.PurposeWorkloadEnroll, signed, sign.DeviceKey(b.GetSigningPubkey())); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("proof of possession: invalid signature"))
	}
	now := s.cfg.Now()
	var fingerprint []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fingerprint); err != nil {
		return nil, err
	}
	switch {
	case b.GetVersion() != 1:
		return nil, invalid("unknown body version")
	case !bytes.Equal(b.GetNetworkFingerprint(), fingerprint):
		return nil, invalid("the request is for another network")
	case now.Sub(time.UnixMilli(b.GetTimeMs())).Abs() > enrollSkew:
		return nil, invalid("time outside the permitted clock difference")
	case b.GetInstance() != "" && !deviceName.MatchString(b.GetInstance()):
		return nil, invalid("the instance name is not a DNS label")
	case len(req.GetTokenProof()) > 0 == (req.GetK8SToken() != ""):
		return nil, invalid("exactly one of a token proof and a ServiceAccount token")
	case req.GetK8SToken() != "" && b.GetClass() == "":
		return nil, invalid("the class name: necessary with a ServiceAccount token")
	case req.GetK8SToken() == "" && len(b.GetTokenHash()) != 32, req.GetK8SToken() != "" && len(b.GetTokenHash()) != 0:
		return nil, invalid("token hash: 32 bytes with a class token, none with a ServiceAccount token")
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var tokID, classID, className, fixed string
	var claims *k8stoken.Claims
	if token := req.GetK8SToken(); token != "" {
		// The ServiceAccount mode (DR-2, DR-9): the token of the ServiceAccount of the class; the instance is the pod.
		className = b.GetClass()
		err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM workload_classes WHERE network_id = ? AND name = ?`,
			n.id, b.GetClass()).Scan(&classID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, s.k8sSourceLimit(peer, connect.NewError(connect.CodeNotFound, errors.New("no workload class "+
				"with this name")))
		}
		if err != nil {
			return nil, err
		}
		x, err := fsm.WorkloadK8sExpect(ctx, s.cfg.State, n.id, classID)
		if err != nil {
			return nil, err
		}
		if x == nil {
			return nil, s.k8sSourceLimit(peer, connect.NewError(connect.CodeFailedPrecondition,
				errors.New("the workload class has no ServiceAccount")))
		}
		if claims, err = x.Check(token, now); err != nil {
			return nil, s.k8sTokenError(ctx, x.Cluster, peer, connect.CodeUnauthenticated, err)
		}
		if b.GetInstance() != "" && b.GetInstance() != claims.Pod {
			return nil, invalid("the instance name is not the name of the pod of the token")
		}
		if !s.k8s.replay.UseFor(claims, k8sBind("workload", b.GetNebulaPubkey()), now) {
			return nil, s.k8sTokenError(ctx, x.Cluster, peer, connect.CodeUnauthenticated,
				errors.New("used before for another key"))
		}
		fixed = claims.Pod
	} else {
		// An unknown class token does not go into the Raft log.
		var proofKey []byte
		var uses, maxUses, expires int64
		var revoked sql.NullInt64
		err = s.cfg.State.QueryRowContext(ctx, `SELECT t.id, t.class_id, c.name, t.instance, t.proof_pubkey, t.uses,
			t.max_uses, t.expires_ms, t.revoked_ms
			FROM workload_tokens t JOIN workload_classes c ON c.id = t.class_id WHERE t.hash = ?`, b.GetTokenHash()).
			Scan(&tokID, &classID, &className, &fixed, &proofKey, &uses, &maxUses, &expires, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("unknown class token"))
		}
		if err != nil {
			return nil, err
		}
		if sign.VerifyAll(sign.PurposeWorkloadToken, &signv1.Signed{Body: signed.GetBody(), Signatures: req.GetTokenProof()},
			sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: proofKey}) != nil {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("the proof of the token is not valid"))
		}
		// S-651: a token that is not open takes nothing from the budgets of the token and of the instance name (the
		// state machine checks it again).
		switch {
		case revoked.Valid:
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("token %s is revoked", tokID))
		case expires <= now.UnixMilli():
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("token %s is expired", tokID))
		case uses >= maxUses:
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("token %s has no uses left", tokID))
		}
		if wait := s.limits.token.Allow(string(b.GetTokenHash()), now); wait > 0 {
			s.metrics.limited.WithLabelValues("token").Inc()
			return nil, tooMany(wait)
		}
	}

	s.enrollMu.Lock()
	id, err := ids.New(ids.Device, now)
	if err != nil {
		s.enrollMu.Unlock()
		return nil, err
	}
	inst := fixed
	if inst == "" {
		inst = b.GetInstance()
	}
	if inst == "" { // a name of the node: from the random part of the device ID
		inst = "i-" + strings.ToLower(id[len(id)-8:])
	}
	// Plan 73 DR-10: at most 6 enrollments in an hour into one instance name (a slot).
	if wait := s.limits.k8sEnroll.Allow("workload/"+classID+"/"+inst, now); wait > 0 {
		s.enrollMu.Unlock()
		s.metrics.limited.WithLabelValues("workload_enroll").Inc()
		return nil, tooMany(wait)
	}
	_, ip4, ip6, err := fsm.NextDeviceAddrs(ctx, s.cfg.State, n.id, now.UnixMilli())
	if err != nil {
		s.enrollMu.Unlock()
		if errors.Is(err, fsm.ErrPoolFull) {
			return nil, connect.NewError(connect.CodeResourceExhausted, err)
		}
		return nil, err
	}
	p := &raftv1.EnrollWorkload{DeviceId: id, Ip4: ip4.String(), Ip6: ip6.String(), TimeMs: now.UnixMilli(),
		Body: signed, TokenProof: req.GetTokenProof(), Instance: inst}
	if claims != nil {
		// S-331: the command has the statement of the signer, not the token.
		p.K8SEnrollment, err = s.attestK8s(ctx, statemodel.KindK8sWorkload, classID, req.GetK8SToken(),
			&signv1.K8SEnrollment{Version: 1, NetworkId: n.id, NodeId: s.cfg.NodeID, WorkloadClassId: classID,
				NebulaPubkey: b.GetNebulaPubkey(), SigningPubkey: b.GetSigningPubkey(), TokenHash: claims.Hash[:],
				TokenIatMs: claims.IssuedAt.UnixMilli(), TokenExpMs: claims.Expiry.UnixMilli(), Namespace: claims.Namespace,
				ServiceAccount: claims.ServiceAccount, ServiceAccountUid: claims.ServiceAccountUID, Pod: claims.Pod,
				PodUid: claims.PodUID, KubernetesNode: claims.Node, TimeMs: now.UnixMilli()})
		if err != nil {
			s.enrollMu.Unlock()
			return nil, err
		}
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_ENROLL_WORKLOAD, p)
	if err == nil {
		err = s.apply(ctx, entry)
	}
	s.enrollMu.Unlock()
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnavailable {
			err = connect.NewError(connect.CodeUnavailable, errors.New("the enrollment of an instance needs the quorum "+
				"of the server nodes: try again later"))
		}
		s.log.Info("instance enrollment refused", "class", className, "instance", inst, "error", err)
		return nil, err
	}
	// The device: new, or the device of the slot.
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT device_id FROM workload_instances WHERE class_id = ? AND name = ?`,
		classID, inst).Scan(&id); err != nil {
		return nil, err
	}
	code := s.verificationCode(ctx, b.GetNebulaPubkey(), b.GetSigningPubkey())
	s.audit(ctx, tokID, auditDeviceEnrolled, id, map[string]any{"name": inst + "." + className, "source": peer,
		"verification_code": code, "workload": className})
	view, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	d, err := loadDevice(ctx, view, id)
	if err != nil {
		return nil, err
	}
	certs, err := s.issue(ctx, n, d, true, true)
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
	s.log.Info("instance enrolled", "device", id, "name", d.name)
	return connect.NewResponse(&apiv1.EnrollWorkloadResponse{Instance: inst, Enrollment: &apiv1.EnrollResponse{
		DeviceId: id, State: stateOf[d.state], VerificationCode: code, Certs: certs, Manifests: manifests,
		Config: snap.bundles[id]}}), nil
}
