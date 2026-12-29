package server

// The enrollment with OIDC (release 0.21, plan 32 §5.3): the device proves its keys with the signed body, the user
// logs in at the IdP, the node checks the ID token, evaluates the identity rules, makes the user at the first login
// (just-in-time) and enrolls the device. Only a credential node (question 211).

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/identity/rules"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/textsafe"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// oidcEnrollBody checks the signed body of an enrollment with OIDC.
func (s *Server) oidcEnrollBody(ctx context.Context, signed *signv1.Signed) (*apiv1.EnrollBody, error) {
	if pub, priv := s.credentialKey(); pub == nil || priv == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("this node has no credential key"))
	}
	body, err := s.enrollBody(ctx, signed)
	if err != nil {
		return nil, err
	}
	if body.GetIdp() == "" || len(body.GetTokenHash()) != 0 {
		return nil, invalid("an enrollment with OIDC: the body has the IdP and no token")
	}
	return body, nil
}

// BeginOidcEnroll begins the enrollment of a device with an IdP (plan 32 §5.3).
func (e *enrollService) BeginOidcEnroll(ctx context.Context, req *connect.Request[apiv1.BeginOidcEnrollRequest]) (*connect.Response[apiv1.BeginOidcEnrollResponse], error) {
	s := e.s
	var resp *apiv1.BeginOidcLoginResponse
	err := s.limitedEnroll(ctx, req.Peer().Addr, func() error {
		body, err := s.oidcEnrollBody(ctx, req.Msg.GetBody())
		if err != nil {
			return err
		}
		if err := s.checkDeviceFeatures(ctx, req.Msg.GetFeatures()); err != nil {
			return err
		}
		h := sha256.Sum256(req.Msg.GetBody().GetBody())
		// Plan 68 §4.3 (SEC-01): the node does not know the user yet: a fresh authentication for the shortest short
		// limit of the network; the state machine checks auth_time against the limit of the new device.
		n, err := s.network(ctx)
		if err != nil {
			return err
		}
		limit, err := statemodel.ShortestShortLimit(ctx, s.cfg.State, n.id)
		if err != nil {
			return err
		}
		ch := &signv1.OidcChallenge{EnrollBodyHash: h[:]}
		freshParameters(ch, req.Msg.GetFlow(), limit, req.Msg.GetPromptLogin())
		resp, err = s.beginOidc(ctx, ch, body.GetIdp(), req.Msg.GetFlow(), req.Msg.GetPort(), false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.BeginOidcEnrollResponse{Begin: resp}), nil
}

// CompleteOidcEnroll completes the enrollment: the ID token, the rules, the user, the device.
func (e *enrollService) CompleteOidcEnroll(ctx context.Context, req *connect.Request[apiv1.CompleteOidcEnrollRequest]) (*connect.Response[apiv1.CompleteOidcEnrollResponse], error) {
	s := e.s
	var resp *apiv1.CompleteOidcEnrollResponse
	err := s.limitedEnroll(ctx, req.Peer().Addr, func() (err error) {
		resp, err = s.completeOidcEnroll(ctx, req)
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (s *Server) completeOidcEnroll(ctx context.Context, req *connect.Request[apiv1.CompleteOidcEnrollRequest]) (*apiv1.CompleteOidcEnrollResponse, error) {
	signed := req.Msg.GetBody()
	body, err := s.oidcEnrollBody(ctx, signed)
	if err != nil {
		return nil, err
	}
	ch, sec, err := s.openOidcChallenge(ctx, req.Msg.GetChallenge())
	if err != nil {
		return nil, err
	}
	if h := sha256.Sum256(signed.GetBody()); string(ch.GetEnrollBodyHash()) != string(h[:]) || ch.GetDeviceId() != "" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("the OIDC login is not for this enrollment (start again)"))
	}
	actor := ""
	refuse := func(code connect.Code) func(idp, why string) error {
		return func(idp, why string) error {
			if actor == "" {
				actor = "idp:" + idp
			}
			s.log.Info("enrollment with OIDC refused", "idp", idp, "device", body.GetDeviceName(), "reason", why)
			s.audit(ctx, actor, auditLoginFailed, "", map[string]any{"source": req.Peer().Addr, "idp": idp, "error": why,
				"enrollment": body.GetDeviceName()})
			return connect.NewError(code, errors.New("enrollment with OIDC refused: "+why))
		}
	}
	fail := refuse(connect.CodePermissionDenied)
	id, pending, err := s.completeOidc(ctx, ch, sec, oidcAnswer{state: req.Msg.GetState(), code: req.Msg.GetCode(),
		err: req.Msg.GetError()}, refuse(connect.CodeUnauthenticated))
	if pending {
		return &apiv1.CompleteOidcEnrollResponse{Pending: true}, nil
	}
	if err != nil {
		return nil, err
	}
	idp := id.idp
	if err := s.checkDeviceFeatures(ctx, req.Msg.GetFeatures()); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	o := &raftv1.EnrollOidcDevice{IdpId: idp.id, IdpKey: id.key, OidcBegunMs: ch.GetBegunMs(),
		PromptLogin: ch.GetPromptLogin()}
	var login, kind, state string
	var deleted sql.NullInt64
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id, login, kind, state, deleted_ms FROM users WHERE network_id = ?
		AND idp_id = ? AND idp_key = ?`, n.id, idp.id, id.key).Scan(&o.UserId, &login, &kind, &state, &deleted)
	switch {
	case errors.Is(err, sql.ErrNoRows): // the first login: a new user (just-in-time)
		if o.UserId, err = ids.New(ids.User, now); err != nil {
			return nil, err
		}
		o.NewUser, kind = true, "oidc"
		claim, _ := id.claims[idp.loginClaim].(string)
		o.Login = LoginFrom(claim, id.key)
		open, err := fsm.LoginNamesRecorded(ctx, s.cfg.State)
		if err != nil {
			return nil, err
		}
		if login, err = fsm.FreeLogin(ctx, s.cfg.State, n.id, o.Login, open); err != nil {
			return nil, fail(idp.name, err.Error())
		}
		if name, _ := id.claims["name"].(string); name != "" {
			o.DisplayName = truncate(textsafe.Clean(name), 200)
		}
		if email, _ := id.claims["email"].(string); len(email) <= 254 {
			o.Email = email
		}
	case err != nil:
		return nil, err
	case deleted.Valid || state != "active":
		actor = o.UserId
		return nil, fail(idp.name, "the user of the account is not active")
	default:
		actor = o.UserId
	}
	res, err := s.evaluateRules(ctx, id, rules.User{Login: login, Kind: kind})
	switch {
	case err != nil:
		return nil, fail(idp.name, err.Error())
	case res == nil:
		return nil, fail(idp.name, "the network has no identity rules: no enrollment with OIDC (magrathea admin idp rules)")
	case res.Denied:
		return nil, fail(idp.name, "the identity rules deny the user")
	case res.Enroll == nil:
		return nil, fail(idp.name, "no enroll rule of the identity rules matches the user")
	}
	o.Mode = res.Enroll.Mode
	if p := res.Enroll.Profile; p != "" { // question 195: the settings and the groups of the profile
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM profiles WHERE network_id = ? AND name = ?
			AND deleted_ms IS NULL`, n.id, p).Scan(&o.ProfileId); err != nil {
			return nil, fail(idp.name, "the profile "+p+" of the enroll rule does not exist")
		}
	}
	if o.Proof, err = s.idpProof(id, o.UserId); err != nil {
		return nil, err
	}

	s.enrollMu.Lock()
	devID, err := ids.New(ids.Device, now)
	if err != nil {
		s.enrollMu.Unlock()
		return nil, err
	}
	_, ip4, ip6, err := fsm.NextDeviceAddrs(ctx, s.cfg.State, n.id, now.UnixMilli())
	if err != nil {
		s.enrollMu.Unlock()
		if errors.Is(err, fsm.ErrPoolFull) {
			return nil, connect.NewError(connect.CodeResourceExhausted, err)
		}
		return nil, err
	}
	o.Device = &raftv1.EnrollDevice{DeviceId: devID, Name: body.GetDeviceName(), NebulaPubkey: body.GetNebulaPubkey(),
		SigningPubkey: body.GetSigningPubkey(), Ip4: ip4.String(), Ip6: ip6.String(), TimeMs: now.UnixMilli(),
		EnrollBody: signed.GetBody()}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_ENROLL_OIDC_DEVICE, o)
	var before map[string]*statemodel.Idle
	if err == nil && !o.NewUser {
		before = s.limitsBefore(ctx, []string{o.UserId}) // plan 68 §4.1: the memberships of the identity rules
	}
	if err == nil {
		if err = s.apply(ctx, entry); err == nil {
			s.limitsLonger(ctx, "idp:"+idp.name, "idp", []string{o.UserId}, before)
		}
	}
	// Without quorum (question 210): a new device of a known, active user that is not lapsed goes into the local
	// queue; it gets only the bootstrap certificate and waits until the cluster has it.
	queued := false
	if connect.CodeOf(err) == connect.CodeUnavailable {
		if qerr := s.enrollQueuedOidc(ctx, o, n.id); qerr == nil {
			queued, err = true, nil
			s.log.Warn("device enrolled with OIDC without quorum: queued for the cluster", "device", devID,
				"name", body.GetDeviceName())
		} else {
			err = connect.NewError(connect.CodeUnavailable, fmt.Errorf("the cluster has no quorum: %v; try again later", qerr))
		}
	}
	s.enrollMu.Unlock()
	if err != nil {
		s.log.Info("enrollment with OIDC refused", "device", body.GetDeviceName(), "error", err)
		return nil, err
	}
	actor = o.UserId
	s.audit(ctx, actor, auditDeviceEnrolled, devID, map[string]any{"name": body.GetDeviceName(), "source": req.Peer().Addr,
		"verification_code": s.verificationCode(ctx, body.GetNebulaPubkey(), body.GetSigningPubkey()), "idp": idp.name,
		"new_user": o.NewUser, "mode": o.Mode, "queued": queued})
	r, err := s.enrolled(ctx, n, devID, body)
	if err != nil {
		return nil, err
	}
	if queued { // question 210: pending (only the bootstrap certificate) until the cluster has the device
		r.Msg.State = apiv1.DeviceState_DEVICE_STATE_PENDING
	}
	return &apiv1.CompleteOidcEnrollResponse{Enrollment: r.Msg}, nil
}

// LoginFrom makes a login (a DNS label) from the login claim of a new user, else from the key (plan 32 §5.3): the
// part before "@", in lower case, other characters as "-".
func LoginFrom(claim, key string) string {
	v := claim
	if v == "" {
		v = "user-" + key
	}
	if i := strings.IndexByte(v, '@'); i > 0 {
		v = v[:i]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(v) {
		switch {
		case r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if len(out) > 60 {
		out = strings.TrimRight(out[:60], "-")
	}
	if out == "" {
		out = "user"
	}
	return out
}

// MaxIdpDescriptor is the longest validity of a descriptor for an IdP.
const MaxIdpDescriptor = 3 * 365 * 24 * time.Hour

// idpDescriptor makes a descriptor without a token for the enrollment with an IdP (plan 32 §3): not a secret; all
// users of the IdP can share it (a file, a QR code, MDM). An owner or admin makes it.
func (s *Server) idpDescriptor(ctx context.Context, user string, m *apiv1.MakeJoinDescriptorRequest) (*connect.Response[apiv1.MakeJoinDescriptorResponse], error) {
	idp, err := s.loadIdp(ctx, "name", m.GetIdp())
	if err != nil {
		return nil, err
	}
	if idp == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("the network has no IdP %q", m.GetIdp()))
	}
	if len(m.GetTokenHash()) != 0 || m.GetToken() != "" {
		return nil, invalid("a descriptor for an IdP has no token")
	}
	valid := 365 * 24 * time.Hour
	if m.GetValidMs() != 0 {
		valid = time.Duration(m.GetValidMs()) * time.Millisecond
	}
	if valid <= 0 || valid > MaxIdpDescriptor {
		return nil, invalid("the validity of the descriptor: at most 3 years")
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var fp []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fp); err != nil {
		return nil, err
	}
	pin, err := tlspin.Pin(ed25519.PublicKey(s.signer.Public().Key))
	if err != nil {
		return nil, err
	}
	sd, err := joindesc.Make(joindesc.Params{NetworkName: n.name, Fingerprint: fp, Endpoints: s.apiEndpoints(ctx),
		Pins: [][]byte{pin}, Expires: s.cfg.Now().Add(valid), IssuerNodeID: s.cfg.NodeID, Idp: idp.name}, s.signer, s.cfg.NodeCert)
	if err != nil {
		return nil, err
	}
	text, err := joindesc.EncodeText(sd)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, user, auditJoinDescriptor, idp.id, map[string]any{"idp": idp.name})
	return connect.NewResponse(&apiv1.MakeJoinDescriptorResponse{Text: text}), nil
}

// workloadDescriptor makes the join text of a workload class with a Kubernetes ServiceAccount (plan 73 §14): a
// descriptor without a token, with the name of the class; not a secret. A class with tokens gets its join text with
// each token.
func (s *Server) workloadDescriptor(ctx context.Context, user string, m *apiv1.MakeJoinDescriptorRequest) (*connect.Response[apiv1.MakeJoinDescriptorResponse], error) {
	if len(m.GetTokenHash()) != 0 || m.GetToken() != "" || m.GetIdp() != "" {
		return nil, invalid("a descriptor for a workload class has no token and no IdP")
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var id string
	var cluster sql.NullString
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id, k8s_cluster_id FROM workload_classes WHERE network_id = ?
		AND name = ?`, n.id, m.GetWorkloadClass()).Scan(&id, &cluster)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("the network has no workload class %q",
			m.GetWorkloadClass()))
	}
	if err != nil {
		return nil, err
	}
	if !cluster.Valid {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the workload class %s has no "+
			"Kubernetes ServiceAccount: its instances enroll with a token (the join text of the token)",
			m.GetWorkloadClass()))
	}
	valid := 365 * 24 * time.Hour
	if m.GetValidMs() != 0 {
		valid = time.Duration(m.GetValidMs()) * time.Millisecond
	}
	if valid <= 0 || valid > MaxIdpDescriptor {
		return nil, invalid("the validity of the descriptor: at most 3 years")
	}
	var fp []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fp); err != nil {
		return nil, err
	}
	pin, err := tlspin.Pin(ed25519.PublicKey(s.signer.Public().Key))
	if err != nil {
		return nil, err
	}
	// S-630: all nodes, so that the pods of the class enroll also while this node is stopped.
	var eps []string
	var pins [][]byte
	if cur, err := s.CurrentManifest(ctx); err == nil {
		eps, pins = joinNodes(cur, s.cfg.NodeID, s.apiEndpoints(ctx), pin)
	} else {
		eps, pins = s.apiEndpoints(ctx), [][]byte{pin}
	}
	sd, err := joindesc.Make(joindesc.Params{NetworkName: n.name, Fingerprint: fp, Endpoints: eps,
		Pins: pins, Expires: s.cfg.Now().Add(valid), IssuerNodeID: s.cfg.NodeID,
		WorkloadClass: m.GetWorkloadClass()}, s.signer, s.cfg.NodeCert)
	if err != nil {
		return nil, err
	}
	text, err := joindesc.EncodeText(sd)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, user, auditJoinDescriptor, id, map[string]any{"workload_class": m.GetWorkloadClass()})
	return connect.NewResponse(&apiv1.MakeJoinDescriptorResponse{Text: text}), nil
}

// enrollQueuedOidc queues the enrollment of a known user without quorum (question 210): the user is active, has the
// account and is not lapsed; the address comes from the IP pool lease of this node.
func (s *Server) enrollQueuedOidc(ctx context.Context, o *raftv1.EnrollOidcDevice, networkID string) error {
	if o.GetNewUser() {
		return errors.New("the first login of a user needs quorum")
	}
	// The guard of the signer (ADR-0052) accepts a queued device only with the entitlement of its token; a queued
	// enrollment with OIDC has no token (IDEA-0021).
	if s.cfg.Guarded {
		return errors.New("the signer issues no certificate for an enrollment with OIDC without quorum")
	}
	var lapse sql.NullString
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT p.lapse_reason FROM users u LEFT JOIN idp_proofs p ON p.user_id = u.id
		WHERE u.id = ? AND u.state = 'active' AND u.deleted_ms IS NULL`, o.GetUserId()).Scan(&lapse); err != nil {
		return errors.New("the user is not active")
	}
	if lapse.Valid {
		return errors.New("the user is lapsed: the resume needs quorum")
	}
	qs, err := s.queued(ctx)
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, q := range qs {
		used[q.p.GetIp4()] = true
	}
	if o.Device.Ip4, o.Device.Ip6, err = s.leaseAddrs(ctx, networkID, o.GetDevice().GetTimeMs(), used); err != nil {
		return err
	}
	o.Proof = nil // a login without quorum renews no proof
	signed, err := sign.SignMessage(sign.PurposeRaftCommand, o, s.signer)
	if err != nil {
		return err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_ENROLL_OIDC_DEVICE,
		Payload: signed.GetBody(), Signer: s.cfg.NodeID, Signatures: signed.GetSignatures()})
	if err != nil {
		return err
	}
	if _, err := s.cfg.Local.ExecContext(ctx, `INSERT INTO local_queue (command_type, payload, created_ms) VALUES (?, ?, ?)`,
		int64(raftv1.CommandType_COMMAND_TYPE_ENROLL_OIDC_DEVICE), entry, s.cfg.Now().UnixMilli()); err != nil {
		return err
	}
	s.metrics.queued.Inc()
	return nil
}

// joinNodes returns the endpoints of a join text that names all nodes (S-630): the endpoints of this node first, then
// the API endpoints of the other nodes of the manifest, each once; the pins of this node and of each other node with
// an endpoint.
func joinNodes(m *signv1.Manifest, self string, own []string, ownPin []byte) ([]string, [][]byte) {
	eps, pins := slices.Clone(own), [][]byte{ownPin}
	for _, n := range m.GetNodes() {
		if n.GetId() == self || len(n.GetTlsSpkiHash()) == 0 {
			continue
		}
		added := false
		for _, ep := range n.GetApiEndpoints() {
			if !slices.Contains(eps, ep) {
				eps, added = append(eps, ep), true
			}
		}
		if added {
			pins = append(pins, n.GetTlsSpkiHash())
		}
	}
	return eps, pins
}
