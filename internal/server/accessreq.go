package server

// The access requests without a credential (release 0.22, plan 32 §5.2, §12.4).

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// RequestAccess records an access request (plan 32 §5.2): the rate limits of the enrollment, the proof of possession
// of the signing key, then node command 46.
func (e *enrollService) RequestAccess(ctx context.Context, req *connect.Request[apiv1.RequestAccessRequest]) (*connect.Response[apiv1.RequestAccessResponse], error) {
	s := e.s
	var resp *connect.Response[apiv1.RequestAccessResponse]
	err := s.limitedEnroll(ctx, req.Peer().Addr, func() error {
		signed := req.Msg.GetBody()
		body, err := s.enrollBody(ctx, signed)
		if err != nil {
			return err
		}
		if len(body.GetTokenHash()) != 0 || body.GetIdp() != "" {
			return invalid("an access request has no token and no IdP")
		}
		n, err := s.network(ctx)
		if err != nil {
			return err
		}
		if on, err := fsm.RequestAccessOn(ctx, s.cfg.State, n.id); err != nil {
			return err
		} else if !on {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("the network accepts no access requests"))
		}
		if err := s.checkDeviceFeatures(ctx, req.Msg.GetFeatures()); err != nil {
			return err
		}
		now := s.cfg.Now()
		id, err := ids.New(ids.Access, now)
		if err != nil {
			return err
		}
		rec := &raftv1.RecordAccessRequest{RequestId: id, EnrollBody: signed.GetBody(), ClaimedName: req.Msg.GetClaimedName(),
			ClaimedEmail: req.Msg.GetClaimedEmail(), TimeMs: now.UnixMilli()}
		// S-194: the signed body (the accepted documents) only when all server nodes have release 0.40.
		if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureConsentTypes); err != nil {
			return err
		} else if on {
			rec.Enroll = signed
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST, rec)
		if err != nil {
			return err
		}
		if err := s.apply(ctx, entry); err != nil {
			s.log.Info("access request refused", "device", body.GetDeviceName(), "error", err)
			return err
		}
		code := e.s.verificationCode(ctx, body.GetNebulaPubkey(), body.GetSigningPubkey())
		s.audit(ctx, "source:"+sourceKey(req.Peer().Addr), auditAccessRequested, id, map[string]any{
			"name": body.GetDeviceName(), "claimed_name": req.Msg.GetClaimedName(), "claimed_email": req.Msg.GetClaimedEmail(),
			"verification_code": code})
		resp = connect.NewResponse(&apiv1.RequestAccessResponse{RequestId: id, VerificationCode: code,
			ExpiresMs: now.Add(fsm.AccessRequestLifetime).UnixMilli()})
		return nil
	})
	return resp, err
}

// accessPollSkew is the permitted clock difference of a poll.
const accessPollSkew = 5 * time.Minute

// GetAccessRequest gives the state of an access request to the device of the request (a poll signed by its key).
func (e *enrollService) GetAccessRequest(ctx context.Context, req *connect.Request[apiv1.GetAccessRequestRequest]) (*connect.Response[apiv1.GetAccessRequestResponse], error) {
	s := e.s
	if wait := s.limits.manifests.Allow(sourceKey(req.Peer().Addr), s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("access_poll").Inc()
		return nil, tooMany(wait)
	}
	signed := req.Msg.GetPoll()
	poll := &apiv1.AccessPoll{}
	if err := proto.Unmarshal(signed.GetBody(), poll); err != nil {
		return nil, invalid("malformed poll")
	}
	var signing, body []byte
	var denied sql.NullInt64
	var device sql.NullString
	err := s.cfg.State.QueryRowContext(ctx, `SELECT signing_pubkey, enroll_body, denied_ms, device_id FROM access_requests
		WHERE id = ? AND expires_ms > ?`, poll.GetRequestId(), s.cfg.Now().UnixMilli()).Scan(&signing, &body, &denied, &device)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no access request (expired, or access requests are off)"))
	}
	if err != nil {
		return nil, err
	}
	if sign.VerifyAll(sign.PurposeAccessPoll, signed, sign.DeviceKey(signing)) != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("the poll is not signed by the key of the request"))
	}
	if s.cfg.Now().Sub(time.UnixMilli(poll.GetTimeMs())).Abs() > accessPollSkew {
		return nil, invalid("time outside the permitted clock difference")
	}
	switch {
	case denied.Valid:
		return connect.NewResponse(&apiv1.GetAccessRequestResponse{State: "denied"}), nil
	case !device.Valid:
		return connect.NewResponse(&apiv1.GetAccessRequestResponse{State: "open"}), nil
	}
	b := &apiv1.EnrollBody{}
	if err := proto.Unmarshal(body, b); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var state string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ?`, device.String).Scan(&state); err != nil {
		return nil, err
	}
	if state == "revoked" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the device of the request is revoked"))
	}
	r, err := s.enrolled(ctx, n, device.String, b)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetAccessRequestResponse{State: "approved", Enrollment: r.Msg}), nil
}

// ListAccessRequests returns the access requests of the network (plan 32 §5.2).
func (a *adminService) ListAccessRequests(ctx context.Context, _ *connect.Request[apiv1.ListAccessRequestsRequest]) (*connect.Response[apiv1.ListAccessRequestsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListAccessRequestsResponse{}
	if resp.RequestAccess, err = fsm.RequestAccessOn(ctx, s.cfg.State, n.id); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, name, nebula_pubkey, signing_pubkey, enroll_body, claimed_name,
		claimed_email, created_ms, expires_ms, denied_ms, device_id FROM access_requests WHERE network_id = ? AND expires_ms > ?
		ORDER BY created_ms`, n.id, s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accepted [][][]byte
	for rows.Next() {
		r := &apiv1.AccessRequest{State: "open"}
		var nebula, signing, body []byte
		var denied sql.NullInt64
		var device sql.NullString
		if err := rows.Scan(&r.Id, &r.Name, &nebula, &signing, &body, &r.ClaimedName, &r.ClaimedEmail, &r.CreatedMs,
			&r.ExpiresMs, &denied, &device); err != nil {
			return nil, err
		}
		r.VerificationCode = a.s.verificationCode(ctx, nebula, signing)
		b := &apiv1.EnrollBody{}
		if proto.Unmarshal(body, b) == nil {
			r.Platform = b.GetPlatform()
		}
		accepted = append(accepted, b.GetAcceptedDocuments())
		switch {
		case denied.Valid:
			r.State = "denied"
		case device.Valid:
			r.State, r.DeviceId = "approved", device.String
		}
		resp.Requests = append(resp.Requests, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i, hs := range accepted { // release 0.40 (plan 47 §5.4): the documents that the requester accepted
		if resp.Requests[i].AcceptedDocuments, err = fsm.DocumentTitles(ctx, s.cfg.State, hs); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(resp), nil
}

// ListJoinDocuments gives the required documents of the network for a new user (plan 47 §5.4): public, as the
// manifests, with the rate limit of the source. The agent checks the hashes.
func (e *enrollService) ListJoinDocuments(ctx context.Context, req *connect.Request[apiv1.ListJoinDocumentsRequest]) (*connect.Response[apiv1.ListJoinDocumentsResponse], error) {
	s := e.s
	if wait := s.limits.manifests.Allow(sourceKey(req.Peer().Addr), s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("join_documents").Inc()
		return nil, tooMany(wait)
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	if on, err := fsm.RequestAccessOn(ctx, s.cfg.State, n.id); err != nil {
		return nil, err
	} else if !on {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the network accepts no access requests"))
	}
	ds, err := fsm.JoinDocuments(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListJoinDocumentsResponse{Documents: ds}), nil
}
