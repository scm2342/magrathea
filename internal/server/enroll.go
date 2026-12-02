package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/netip"
	"regexp"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// enrollSkew is the permitted clock difference of an enrollment request (plans/16: ±5 minutes).
const enrollSkew = 5 * time.Minute

var deviceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type enrollService struct{ s *Server }

var stateOf = map[string]apiv1.DeviceState{
	"pending": apiv1.DeviceState_DEVICE_STATE_PENDING, "quarantined": apiv1.DeviceState_DEVICE_STATE_QUARANTINED,
	"lapsed": apiv1.DeviceState_DEVICE_STATE_LAPSED,
	"active": apiv1.DeviceState_DEVICE_STATE_ACTIVE, "suspended": apiv1.DeviceState_DEVICE_STATE_SUSPENDED,
	"revoked": apiv1.DeviceState_DEVICE_STATE_REVOKED,
}

func invalid(msg string) error { return connect.NewError(connect.CodeInvalidArgument, errors.New(msg)) }

// Enroll enrolls a device with a token (plans/03). The body is signed by the new signing key of the device: the
// proof of possession. The node checks the request, selects the address, and applies EnrollDevice through Raft.
// Then it issues the certificates and returns the manifests and the configuration.
func (e *enrollService) Enroll(ctx context.Context, req *connect.Request[apiv1.EnrollRequest]) (*connect.Response[apiv1.EnrollResponse], error) {
	var resp *connect.Response[apiv1.EnrollResponse]
	err := e.s.limitedEnroll(ctx, req.Peer().Addr, func() (err error) {
		resp, err = e.enroll(ctx, req)
		return err
	})
	return resp, err
}

// limitedEnroll runs an enrollment step under the rate limits of plans/02 (the source address), with the alert at
// many failures.
func (s *Server) limitedEnroll(ctx context.Context, peer string, f func() error) error {
	// Rate limits first (plans/02): the signature check and the Raft command cost work.
	source := sourceKey(peer)
	if wait := s.limits.enroll.Allow(source, s.cfg.Now()); wait > 0 {
		s.log.Info("enrollment rate limit", "source", source)
		s.metrics.limited.WithLabelValues("enroll_source").Inc()
		s.metrics.enrolls.WithLabelValues("rate_limited").Inc()
		return tooMany(wait)
	}
	at, err := beginAttempt(s.cfg.Now, backoffKey{s.limits.enrollSource, source})
	if err != nil {
		s.log.Info("enrollment delayed", "source", source)
		s.metrics.limited.WithLabelValues("enroll_failures").Inc()
		s.metrics.enrolls.WithLabelValues("rate_limited").Inc()
		return err
	}
	err = f()
	code := connect.CodeOf(err)
	failure := code == connect.CodeInvalidArgument || code == connect.CodeUnauthenticated ||
		code == connect.CodeFailedPrecondition
	if n := at.end(err, failure); n > 0 && s.limits.cfg.AlertFailures > 0 && n%s.limits.cfg.AlertFailures == 0 {
		s.log.Warn("alert: many failed enrollments", "source", source, "failures", n)
		s.metrics.alerts.WithLabelValues("enroll_failures").Inc()
		s.audit(ctx, "source:"+source, auditAlertEnrollments, "", map[string]any{"failures": n, "error": errText(err)})
	}
	s.metrics.enrolls.WithLabelValues(result(err)).Inc()
	return err
}

func (e *enrollService) enroll(ctx context.Context, req *connect.Request[apiv1.EnrollRequest]) (*connect.Response[apiv1.EnrollResponse], error) {
	s := e.s
	signed := req.Msg.GetBody()
	body, err := s.enrollBody(ctx, signed)
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	// A client of 0.14 sends the hash and the proof of the token (F21); an older client the value.
	tokenHash := sha256.Sum256([]byte(req.Msg.GetToken()))
	if th := req.Msg.GetTokenHash(); len(th) > 0 {
		if len(th) != 32 || req.Msg.GetToken() != "" {
			return nil, invalid("token_hash: 32 bytes, without the token")
		}
		copy(tokenHash[:], th)
	}
	if !bytes.Equal(body.GetTokenHash(), tokenHash[:]) || body.GetIdp() != "" {
		return nil, invalid("the body is not for this token")
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}

	// An unknown token does not go into the Raft log (the FSM checks all properties of the token). Each token has
	// a rate limit (plans/07).
	var tokenID string
	var proofKey []byte
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id, proof_pubkey FROM tokens WHERE hash = ?`, tokenHash[:]).
		Scan(&tokenID, &proofKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("unknown token"))
	}
	if err != nil {
		return nil, err
	}
	// The proof of the token (F21): the state machine checks it; the node refuses a wrong one before the log.
	if len(proofKey) > 0 && sign.VerifyAll(sign.PurposeEnrollToken, &signv1.Signed{Body: signed.GetBody(),
		Signatures: req.Msg.GetTokenProof()}, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: proofKey}) != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("the proof of the token is not valid"))
	}
	if err := s.checkDeviceFeatures(ctx, req.Msg.GetFeatures()); err != nil {
		return nil, err
	}
	if wait := s.limits.token.Allow(string(tokenHash[:]), now); wait > 0 {
		s.log.Info("token rate limit", "device", body.GetDeviceName())
		s.metrics.limited.WithLabelValues("token").Inc()
		return nil, tooMany(wait)
	}

	// One enrollment at a time: the address must still be free when the command is applied.
	s.enrollMu.Lock()
	id, err := ids.New(ids.Device, now)
	if err != nil {
		s.enrollMu.Unlock()
		return nil, err
	}
	// A token with a fixed address (plan 31, question 168): that address; else the lowest free one.
	var ip4, ip6 netip.Addr
	h, fixed, err := fsm.TokenAddress(ctx, s.cfg.State, tokenHash[:])
	switch {
	case err != nil:
	case fixed:
		ip4, ip6, err = fsm.DeviceAddrs(ctx, s.cfg.State, n.id, h)
	default:
		_, ip4, ip6, err = fsm.NextDeviceAddrs(ctx, s.cfg.State, n.id, now.UnixMilli())
	}
	if err != nil {
		s.enrollMu.Unlock()
		if errors.Is(err, fsm.ErrPoolFull) {
			return nil, connect.NewError(connect.CodeResourceExhausted, err)
		}
		return nil, err
	}
	p := &raftv1.EnrollDevice{
		DeviceId: id, TokenHash: tokenHash[:], Name: body.GetDeviceName(), NebulaPubkey: body.GetNebulaPubkey(),
		SigningPubkey: body.GetSigningPubkey(), Ip4: ip4.String(), Ip6: ip6.String(), TimeMs: now.UnixMilli(),
		EnrollBody: signed.GetBody(), TokenProof: req.Msg.GetTokenProof(),
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_ENROLL_DEVICE, p)
	if err == nil {
		err = s.apply(ctx, entry)
	}
	// Without quorum: a profile token enrolls from the IP pool lease into the local queue (question 100).
	queued := false
	if connect.CodeOf(err) == connect.CodeUnavailable {
		if err = s.enrollQueued(ctx, p, n.id); err == nil {
			queued = true
			s.log.Warn("device enrolled without quorum: queued for the cluster", "device", id, "name", body.GetDeviceName())
		}
	}
	s.enrollMu.Unlock()
	if err != nil {
		s.log.Info("enrollment refused", "device", body.GetDeviceName(), "error", err)
		return nil, err
	}
	s.audit(ctx, tokenID, auditDeviceEnrolled, id, map[string]any{"name": body.GetDeviceName(), "source": req.Peer().Addr,
		"verification_code": e.s.verificationCode(ctx, body.GetNebulaPubkey(), body.GetSigningPubkey()), "queued": queued})

	return s.enrolled(ctx, n, id, body)
}

// enrollBody checks the signed EnrollBody of a new device: the proof of possession of the signing key, the version,
// the name, the time and the network. The token or the IdP is the check of the caller.
func (s *Server) enrollBody(ctx context.Context, signed *signv1.Signed) (*apiv1.EnrollBody, error) {
	// The key is in the body. The body is parsed once to find the key, and used only after the signature is valid.
	body := &apiv1.EnrollBody{}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return nil, invalid("malformed enrollment body")
	}
	if sign.CheckDeviceKey(body.GetSigningPubkey()) != nil || len(body.GetNebulaPubkey()) != 32 {
		return nil, invalid("public keys: need an Ed25519 or P-256 signing key and an X25519 Nebula key")
	}
	key := sign.DeviceKey(body.GetSigningPubkey())
	if err := sign.VerifyAll(sign.PurposeEnroll, signed, key); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("proof of possession: invalid signature"))
	}
	switch {
	case body.GetVersion() != 1:
		return nil, invalid("unknown body version")
	case !deviceName.MatchString(body.GetDeviceName()):
		return nil, invalid("the device name is not a DNS label")
	case s.cfg.Now().Sub(time.UnixMilli(body.GetTimeMs())).Abs() > enrollSkew:
		return nil, invalid("time outside the permitted clock difference")
	}
	var fingerprint []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fingerprint); err != nil {
		return nil, err
	}
	if !bytes.Equal(body.GetNetworkFingerprint(), fingerprint) {
		return nil, invalid("the request is for another network")
	}
	return body, nil
}

// enrolled issues the certificates of the new device id and returns the answer of the enrollment.
func (s *Server) enrolled(ctx context.Context, n *networkInfo, id string, body *apiv1.EnrollBody) (*connect.Response[apiv1.EnrollResponse], error) {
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
	s.log.Info("device enrolled", "device", id, "name", d.name, "state", d.state)
	return connect.NewResponse(&apiv1.EnrollResponse{
		DeviceId: id, State: stateOf[d.state], VerificationCode: s.verificationCode(ctx, body.GetNebulaPubkey(), body.GetSigningPubkey()),
		Certs: certs, Manifests: manifests, Config: snap.bundles[id],
	}), nil
}

// GetEnrollmentStatus returns the state of the calling device, and its certificates when it became active.
func (e *enrollService) GetEnrollmentStatus(ctx context.Context, req *connect.Request[apiv1.GetEnrollmentStatusRequest]) (*connect.Response[apiv1.GetEnrollmentStatusResponse], error) {
	s := e.s
	caller := deviceFrom(ctx)
	if req.Msg.GetDeviceId() != "" && req.Msg.GetDeviceId() != caller.id {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only the own device"))
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	view, err := s.view(ctx)
	if err != nil {
		return nil, err
	}
	d, err := loadDevice(ctx, view, caller.id)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetEnrollmentStatusResponse{State: stateOf[d.state]}
	var signing []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT signing_pubkey FROM devices WHERE id = ?`, d.id).Scan(&signing); err != nil {
		return nil, err
	}
	resp.VerificationCode = e.s.verificationCode(ctx, d.nebulaPub, signing)
	if d.state == "active" {
		// S-23: the checks of Renew for an operational certificate (the outage budget and the idle limit).
		if err := s.checkStaleness(ctx, d.outageBudget); err != nil {
			return nil, err
		}
		if _, err := s.checkIdle(ctx, view, d); err != nil {
			return nil, err
		}
		if resp.Certs, err = s.issue(ctx, n, d, false, true); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(resp), nil
}

// GetNetworkManifests returns the manifest chain without a signed request. The chain is public: version 1 is
// anchored by the network fingerprint, and each later version is signed (plans/16).
func (e *enrollService) GetNetworkManifests(ctx context.Context, req *connect.Request[apiv1.GetNetworkManifestsRequest]) (*connect.Response[apiv1.GetNetworkManifestsResponse], error) {
	if wait := e.s.limits.manifests.Allow(sourceKey(req.Peer().Addr), e.s.cfg.Now()); wait > 0 {
		e.s.metrics.limited.WithLabelValues("manifests").Inc()
		return nil, tooMany(wait)
	}
	m, err := e.s.manifests(ctx, 0)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetNetworkManifestsResponse{Manifests: m}), nil
}

// VerificationCode is the short code (6 digits) that the device and the approver compare (plans/03); refer to
// statemodel.VerificationCode.
func VerificationCode(nebulaPub, signingPub []byte) string {
	return statemodel.VerificationCode(nebulaPub, signingPub, false)
}

// verificationCode is the code of the network: 8 digits after the gate of release 0.24 (S-17), else 6.
func (s *Server) verificationCode(ctx context.Context, nebulaPub, signingPub []byte) string {
	on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureFixes024)
	return statemodel.VerificationCode(nebulaPub, signingPub, err == nil && on)
}

// manifests returns the signed manifests after version since.
// CurrentManifest returns the newest manifest of the state (the freshness statements, ADR-0043).
func (s *Server) CurrentManifest(ctx context.Context) (*signv1.Manifest, error) {
	var raw []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT signed FROM manifests ORDER BY version DESC LIMIT 1`).Scan(&raw); err != nil {
		return nil, err
	}
	signed, m := &signv1.Signed{}, &signv1.Manifest{}
	if err := proto.Unmarshal(raw, signed); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(signed.GetBody(), m); err != nil {
		return nil, err
	}
	return m, nil
}

// SetFreshness sets the source of the newest freshness statement of the voters (ADR-0043): GetManifests gives it
// to the agents.
func (s *Server) SetFreshness(get func() *signv1.Signed) { s.freshness.Store(&get) }

func (s *Server) manifests(ctx context.Context, since uint64) ([]*signv1.Signed, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT signed FROM manifests WHERE version > ? ORDER BY version`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*signv1.Signed
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		m := &signv1.Signed{}
		if err := proto.Unmarshal(raw, m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
