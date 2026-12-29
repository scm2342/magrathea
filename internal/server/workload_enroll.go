package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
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
	case len(b.GetTokenHash()) != 32:
		return nil, invalid("token hash: 32 bytes")
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	// An unknown token does not go into the Raft log.
	var tokID, classID, fixed string
	var proofKey []byte
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id, class_id, instance, proof_pubkey FROM workload_tokens
		WHERE hash = ?`, b.GetTokenHash()).Scan(&tokID, &classID, &fixed, &proofKey)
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
	if wait := s.limits.token.Allow(string(b.GetTokenHash()), now); wait > 0 {
		s.metrics.limited.WithLabelValues("token").Inc()
		return nil, tooMany(wait)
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
		s.log.Info("instance enrollment refused", "class", b.GetClass(), "instance", inst, "error", err)
		return nil, err
	}
	// The device: new, or the device of the slot.
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT device_id FROM workload_instances WHERE class_id = ? AND name = ?`,
		classID, inst).Scan(&id); err != nil {
		return nil, err
	}
	code := s.verificationCode(ctx, b.GetNebulaPubkey(), b.GetSigningPubkey())
	s.audit(ctx, tokID, auditDeviceEnrolled, id, map[string]any{"name": inst + "." + b.GetClass(), "source": peer,
		"verification_code": code, "workload": b.GetClass()})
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
