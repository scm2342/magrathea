package server

// The debug mode (release 0.17, plans/29; questions 135, 143, 144, 146). The agent reports the debug session of
// its device and the answers to the queries; a debugger starts the queries and reads the answers. The queries and
// the answers go through the replicated state: a debugger at one node and a device at another one work.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

const (
	auditDebugSession = "device.debug_session"
	auditDebugQuery   = "debug.query"
)

// debugRoles may list the open debug sessions; only the role debugger queries them.
var debugRoles = []string{"owner", "admin", "approver", "viewer", fsm.RoleDebugger}

// ReportDebug submits the debug session (signed by the device key) or an answer (signed by the device key) of the
// device of the request. The state machine checks the signatures.
func (a *agentService) ReportDebug(ctx context.Context, req *connect.Request[apiv1.ReportDebugRequest]) (*connect.Response[apiv1.ReportDebugResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	var typ raftv1.CommandType
	var payload proto.Message
	switch m := req.Msg; {
	case m.GetSession() != nil && m.GetAnswer() == nil:
		sess := &raftv1.DebugSession{}
		if err := proto.Unmarshal(m.GetSession().GetBody(), sess); err != nil || sess.GetDeviceId() != id {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the debug session is not of this device"))
		}
		if wait := s.limits.debugSession.Allow(id, s.cfg.Now()); wait > 0 {
			s.metrics.limited.WithLabelValues("debug").Inc()
			return nil, tooMany(wait)
		}
		typ, payload = raftv1.CommandType_COMMAND_TYPE_DEVICE_DEBUG_SESSION, &raftv1.DeviceDebugSession{Session: m.GetSession()}
		defer s.audit(ctx, id, auditDebugSession, id, map[string]any{"until_ms": sess.GetUntilMs(),
			"scopes": sess.GetScopes(), "mcp": sess.GetMcp()})
	case m.GetAnswer() != nil && m.GetSession() == nil:
		body := &raftv1.DebugAnswerBody{}
		if err := proto.Unmarshal(m.GetAnswer().GetBody(), body); err != nil || body.GetDeviceId() != id {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the answer is not of this device"))
		}
		typ, payload = raftv1.CommandType_COMMAND_TYPE_DEBUG_ANSWER, &raftv1.DebugAnswer{Answer: m.GetAnswer()}
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a session or an answer"))
	}
	if err := s.submitNode(ctx, typ, payload); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ReportDebugResponse{}), nil
}

// submitNode submits a node command; a rejection is FailedPrecondition with the reason.
func (s *Server) submitNode(ctx context.Context, typ raftv1.CommandType, p proto.Message) error {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, typ, p)
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, err)
	}
	if res.Rejected() {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New(res.Reason))
	}
	return nil
}

// debugQueries returns the open queries of a device (no answer, newer than one hour), the oldest first.
func (s *Server) debugQueries(ctx context.Context, device string) ([]*apiv1.DebugQueryInfo, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT q.id, q.scope, q.level, coalesce(u.login, ''), q.origin, q.created_ms
		FROM debug_queries q LEFT JOIN users u ON u.id = q.user_id
		WHERE q.device_id = ? AND q.answered_ms = 0 AND q.created_ms > ? ORDER BY q.created_ms, q.id`,
		device, s.cfg.Now().Add(-fsm.DebugQueryLife).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.DebugQueryInfo
	for rows.Next() {
		q := &apiv1.DebugQueryInfo{}
		if err := rows.Scan(&q.Id, &q.Scope, &q.Level, &q.Debugger, &q.Origin, &q.TimeMs); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// debugSession fills the open debug session of a device into the long-poll (none: nothing): its end, and (release
// 0.40, plan 47 §6.1) its scopes, the MCP flag, and the admin who started it under the debug grant.
func (s *Server) debugSession(ctx context.Context, device string, resp *apiv1.WatchConfigResponse) error {
	var until, adminMs int64
	var scopes, admin string
	var mcp bool
	err := s.cfg.State.QueryRowContext(ctx, `SELECT d.debug_until_ms, d.debug_scopes, d.debug_mcp, coalesce(u.login, ''),
		d.debug_admin_ms FROM devices d LEFT JOIN users u ON u.id = d.debug_admin_user_id WHERE d.id = ?`, device).
		Scan(&until, &scopes, &mcp, &admin, &adminMs)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && until <= s.cfg.Now().UnixMilli()) {
		return nil
	}
	if err != nil {
		return err
	}
	resp.DebugUntilMs, resp.DebugMcp = until, mcp
	if scopes != "" {
		resp.DebugScopes = strings.Split(scopes, ",")
	}
	if admin != "" {
		resp.DebugAdmin, resp.DebugAdminMs = admin, adminMs
		if get := s.adminStatement.Load(); get != nil { // plan 65 §5: the agent needs it under a grant of the version 3
			resp.DebugAdminStatement = (*get)(ctx, device, adminMs)
		}
	}
	return nil
}

// ListGrants returns the device grants of the device of the request (release 0.40, plan 47 §6.1); the agent checks
// the hash and the text.
func (a *agentService) ListGrants(ctx context.Context, _ *connect.Request[apiv1.ListGrantsRequest]) (*connect.Response[apiv1.ListGrantsResponse], error) {
	id := deviceFrom(ctx).id
	gs, err := fsm.DeviceGrants(ctx, a.s.cfg.State, id, a.s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	var user sql.NullString
	if err := a.s.cfg.State.QueryRowContext(ctx, `SELECT owner_user_id FROM devices WHERE id = ?`, id).Scan(&user); err != nil {
		return nil, err
	}
	resp := &apiv1.ListGrantsResponse{Grants: gs, UserId: user.String}
	// Plan 65 §4: the reads of the last 24 hours for the notification of the device (no names of the readers).
	reads, err := fsm.DeviceReportReads(ctx, a.s.cfg.State, id, a.s.cfg.Now().Add(-24*time.Hour).UnixMilli())
	if err != nil {
		return nil, err
	}
	for _, r := range reads {
		resp.ReportReads = append(resp.ReportReads, &apiv1.DeviceReportRead{TimeMs: r.TimeMs, Classes: r.Classes})
	}
	return connect.NewResponse(resp), nil
}

// RecordGrant submits the acceptance or the withdrawal of a device grant (RECORD_GRANT) that the device of the request
// signed. The state machine checks the signature, the document and the end.
func (a *agentService) RecordGrant(ctx context.Context, req *connect.Request[apiv1.RecordGrantRequest]) (*connect.Response[apiv1.RecordGrantResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	acc := &signv1.Acceptance{}
	if err := proto.Unmarshal(req.Msg.GetAcceptance().GetBody(), acc); err != nil || acc.GetDeviceId() != id ||
		acc.GetAccepter() != consent.AccepterDevice {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the acceptance is not a grant of this device"))
	}
	if wait := s.limits.debugSession.Allow(id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("debug").Inc()
		return nil, tooMany(wait)
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_RECORD_GRANT, &raftv1.RecordGrant{Acceptance: req.Msg.GetAcceptance()}); err != nil {
		s.log.Info("grant refused", "device", id, "document", acc.GetDocumentId(), "error", err)
		return nil, err
	}
	action := auditConsentAccept
	if acc.GetAction() == "withdraw" {
		action = auditConsentWithdraw
	}
	s.audit(ctx, id, action, acc.GetDocumentId(), map[string]any{"device": id, "accepter": consent.AccepterDevice,
		"hash": fmt.Sprintf("%x", acc.GetHash()), "end_ms": acc.GetEndMs()})
	return connect.NewResponse(&apiv1.RecordGrantResponse{}), nil
}

func (a *adminService) ListDebugSessions(ctx context.Context, _ *connect.Request[apiv1.ListDebugSessionsRequest]) (*connect.Response[apiv1.ListDebugSessionsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, debugRoles); err != nil {
		return nil, err
	}
	rows, err := fsm.DebugSessions(ctx, s.cfg.State, s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListDebugSessionsResponse{}
	for _, r := range rows {
		resp.Sessions = append(resp.Sessions, &apiv1.DebugSessionInfo{Device: r.Device, DeviceId: r.DeviceID,
			UntilMs: r.UntilMs, Scopes: r.Scopes, Mcp: r.MCP})
	}
	return connect.NewResponse(resp), nil
}

// StartDebugQuery submits a query of the debugger for the open debug session of a device. The state machine checks
// the session of the debugger again, the role, the session of the device, the scope and the MCP consent.
func (a *adminService) StartDebugQuery(ctx context.Context, req *connect.Request[apiv1.StartDebugQueryRequest]) (*connect.Response[apiv1.StartDebugQueryResponse], error) {
	s := a.s
	user, err := s.caller(ctx, []string{fsm.RoleDebugger})
	if err != nil {
		return nil, err
	}
	signed, err := signedSessionFrom(ctx)
	if err != nil {
		return nil, err
	}
	m := req.Msg
	origin := textsafe.Clean(m.GetOrigin())
	for len(origin) > fsm.MaxDebugOrigin { // the name of an MCP client can be longer (80 characters)
		_, n := utf8.DecodeLastRuneInString(origin)
		origin = origin[:len(origin)-n]
	}
	if !slices.Contains(fsm.DebugScopes, m.GetScope()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("scope %q (state, network, logs, metrics)", m.GetScope()))
	}
	if wait := s.limits.debugQuery.Allow(user, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("debug").Inc()
		return nil, tooMany(wait)
	}
	var device string
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id FROM devices WHERE name = ? AND state = 'active'`, m.GetDevice()).Scan(&device)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no active device %q", m.GetDevice()))
	}
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	id, err := ids.New(ids.DebugQuery, now)
	if err != nil {
		return nil, err
	}
	q := &raftv1.DebugQuery{Id: id, DeviceId: device, Scope: m.GetScope(), Level: m.GetLevel(), Origin: origin,
		Session: signed, TimeMs: now.UnixMilli()}
	details := map[string]any{"scope": m.GetScope(), "query": id}
	if origin != "" {
		details["origin"] = origin
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_DEBUG_QUERY, q); err != nil {
		details["refused"] = err.Error()
		s.audit(ctx, user, auditDebugQuery, device, details)
		return nil, err
	}
	s.audit(ctx, user, auditDebugQuery, device, details)
	return connect.NewResponse(&apiv1.StartDebugQueryResponse{QueryId: id}), nil
}

// GetDebugAnswer returns the answer to a query of the caller (done false: no answer yet). The data comes from the
// device: untrusted (ADR-0014).
func (a *adminService) GetDebugAnswer(ctx context.Context, req *connect.Request[apiv1.GetDebugAnswerRequest]) (*connect.Response[apiv1.GetDebugAnswerResponse], error) {
	s := a.s
	user, err := s.caller(ctx, []string{fsm.RoleDebugger})
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetDebugAnswerResponse{}
	var answered int64
	var device, scope string
	err = s.cfg.State.QueryRowContext(ctx, `SELECT answered_ms, coalesce(data, x''), coalesce(error, ''), device_id, scope
		FROM debug_queries WHERE id = ? AND user_id = ?`, req.Msg.GetQueryId(), user).
		Scan(&answered, &resp.Data, &resp.Error, &device, &scope)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no query of yours with this ID (or older than one hour)"))
	}
	if err != nil {
		return nil, err
	}
	resp.Done, resp.TimeMs = answered > 0, answered
	if resp.Done && scope == "state" {
		snap, err := s.config(ctx)
		if err != nil {
			return nil, err
		}
		if b := s.bundleFor(snap, device); b != nil {
			resp.ExpectedConfigVersion, resp.ExpectedConfigHash = b.GetConfigVersion(), b.GetConfigHash()
		}
	}
	return connect.NewResponse(resp), nil
}
