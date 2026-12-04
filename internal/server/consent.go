package server

// The documents (release 0.35, plan 47 §4, ADR-0077): the text of a version for the agent, the record of an
// acceptance (a node command with the signature of the device and the session of the user), and the step of the gate.

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
)

// ListOwnDocuments returns the documents of the device of the request and its user (each user with a session).
func (a *adminService) ListOwnDocuments(ctx context.Context, _ *connect.Request[apiv1.ListOwnDocumentsRequest]) (*connect.Response[apiv1.ListOwnDocumentsResponse], error) {
	if _, err := requireSession(ctx, false, a.s.cfg.Now()); err != nil {
		return nil, err
	}
	ds, err := fsm.OwnDocuments(ctx, a.s.cfg.State, deviceFrom(ctx).id, a.s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListOwnDocumentsResponse{Documents: ds}), nil
}

// GetDocument returns a version of a document (empty hash: the current one); the frontend checks the hash.
func (a *adminService) GetDocument(ctx context.Context, req *connect.Request[apiv1.GetDocumentRequest]) (*connect.Response[apiv1.GetDocumentResponse], error) {
	if _, err := requireSession(ctx, false, a.s.cfg.Now()); err != nil {
		return nil, err
	}
	// S-124: the reading roles get each document; another user only a document of the own device.
	if _, err := a.s.caller(ctx, readRoles); err != nil {
		own, err := fsm.OwnDocuments(ctx, a.s.cfg.State, deviceFrom(ctx).id, a.s.cfg.Now().UnixMilli())
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(own, func(w *apiv1.WaitingDocument) bool { return w.GetDocumentId() == req.Msg.GetDocumentId() }) {
			return nil, connect.NewError(connect.CodeNotFound, fsm.ErrNoDocument)
		}
	}
	d, err := fsm.DocumentByHash(ctx, a.s.cfg.State, req.Msg.GetDocumentId(), req.Msg.GetHash())
	if errors.Is(err, fsm.ErrNoDocument) {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetDocumentResponse{Document: d}), nil
}

// RecordConsent submits an acceptance or a withdrawal (RECORD_CONSENT): signed by the device of the request, for the
// user of the session. The state machine checks the signature, the session and the hash again.
func (a *adminService) RecordConsent(ctx context.Context, req *connect.Request[apiv1.RecordConsentRequest]) (*connect.Response[apiv1.RecordConsentResponse], error) {
	s := a.s
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	signed, err := signedSessionFrom(ctx)
	if err != nil {
		return nil, err
	}
	dev := deviceFrom(ctx)
	if wait := s.limits.renew.Allow(dev.id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("renew").Inc()
		return nil, tooMany(wait)
	}
	acc := &signv1.Acceptance{}
	if err := proto.Unmarshal(req.Msg.GetAcceptance().GetBody(), acc); err != nil || acc.GetDeviceId() != dev.id ||
		acc.GetUserId() != sess.GetUserId() {
		return nil, invalid("the acceptance is not of this device and user")
	}
	payload, err := proto.Marshal(&raftv1.RecordConsent{Acceptance: req.Msg.GetAcceptance(), Session: signed})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECORD_CONSENT,
		Payload: payload, Signer: dev.id})
	if err != nil {
		return nil, err
	}
	if err := s.apply(ctx, entry); err != nil {
		s.log.Info("consent refused", "device", dev.id, "document", acc.GetDocumentId(), "error", err)
		return nil, err
	}
	action := auditConsentAccept
	if acc.GetAction() == "withdraw" {
		action = auditConsentWithdraw
	}
	s.audit(ctx, acc.GetUserId(), action, acc.GetDocumentId(), map[string]any{"device": dev.id,
		"hash": fmt.Sprintf("%x", acc.GetHash())})
	return connect.NewResponse(&apiv1.RecordConsentResponse{}), nil
}

// ListDocuments returns the documents with their counts (the reading roles, plan 47 §4.6).
func (a *adminService) ListDocuments(ctx context.Context, req *connect.Request[apiv1.ListDocumentsRequest]) (*connect.Response[apiv1.ListDocumentsResponse], error) {
	if _, err := a.s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	ds, err := fsm.DocumentSummaries(ctx, a.s.cfg.State, req.Msg.GetRetired(), a.s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListDocumentsResponse{Documents: ds}), nil
}

// GetDocumentStatus returns a version, its records and the users who did not accept it (the reading roles).
func (a *adminService) GetDocumentStatus(ctx context.Context, req *connect.Request[apiv1.GetDocumentStatusRequest]) (*connect.Response[apiv1.GetDocumentStatusResponse], error) {
	if _, err := a.s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	st, err := fsm.DocumentStatus(ctx, a.s.cfg.State, req.Msg.GetDocumentId(), req.Msg.GetVersion(), a.s.cfg.Now().UnixMilli())
	if errors.Is(err, fsm.ErrNoDocument) {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(st), nil
}

// ConsentStep submits the step of the gate of the documents with a new freshness statement of the voters (plan 47
// §4.4). The leader calls it; a statement goes only once. It reports whether it submitted a step.
func (s *Server) ConsentStep(ctx context.Context) (bool, error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/54/1"); err != nil || !on {
		return false, err
	}
	get := s.freshness.Load()
	if get == nil {
		return false, nil
	}
	stmt := (*get)()
	if stmt == nil {
		return false, nil
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return false, err
	}
	at, err := freshness.Verify(stmt, manifest.Fingerprint(chain.Signed(0)[0]), chain.Current())
	if err != nil || at.UnixMilli() <= s.consentStepped.Load() {
		return false, nil
	}
	var last int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT consent_step_ms FROM networks`).Scan(&last); err != nil {
		return false, err
	}
	if at.UnixMilli() <= last {
		s.consentStepped.Store(last)
		return false, nil
	}
	before, err := column(ctx, s.cfg.State, `SELECT id FROM devices WHERE consent_restricted_ms IS NOT NULL`)
	if err != nil {
		return false, err
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_CONSENT_STEP,
		&raftv1.ConsentStep{Freshness: stmt})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	s.consentStepped.Store(at.UnixMilli())
	if res.Rejected() {
		return false, fmt.Errorf("the step of the documents: %s", res.Reason)
	}
	// S-116: each device that this step restricted is an audit event of the leader.
	after, err := column(ctx, s.cfg.State, `SELECT id FROM devices WHERE consent_restricted_ms IS NOT NULL`)
	if err != nil {
		return true, err
	}
	for _, d := range after {
		if !slices.Contains(before, d) {
			s.audit(ctx, s.cfg.NodeID, auditConsentRestricted, d, nil)
		}
	}
	return true, nil
}
