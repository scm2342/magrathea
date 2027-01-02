package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"maps"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/netdoc"
	"google.golang.org/protobuf/proto"
)

// configService is the declarative configuration (plan 43, ADR-0073).
type configService struct{ s *Server }

// Export gives the canonical network document of the current revision (plan 43 §3.2): the roles owner, admin,
// approver and viewer. The document and the revision come from one read of the state.
func (c *configService) Export(ctx context.Context, req *connect.Request[apiv1.ExportRequest]) (*connect.Response[apiv1.ExportResponse], error) {
	s := c.s
	types := req.Msg.GetTypes()
	if p := proposerFrom(ctx); p != nil { // plan 43 §6.2: only the object types of the proposer
		if err := s.limitProposer(p, false); err != nil {
			return nil, err
		}
		var err error
		if types, err = p.checkTypes(types); err != nil {
			return nil, err
		}
	} else if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	tx, err := s.cfg.State.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // a read: nothing to keep
	var rev uint64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(number), 0) FROM revisions`).Scan(&rev); err != nil {
		return nil, err
	}
	d, err := fsm.ExportDocument(ctx, tx, types)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	b, err := netdoc.Write(d)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return connect.NewResponse(&apiv1.ExportResponse{Document: b, Revision: rev, DocumentHash: h[:]}), nil
}

// Plan gives the difference between a document and the current revision, and the review (plan 43 §4.2); it changes
// nothing. The roles of Export; the effects need a role that can change the network (else a warning says it).
func (c *configService) Plan(ctx context.Context, req *connect.Request[apiv1.PlanRequest]) (*connect.Response[apiv1.PlanResponse], error) {
	s := c.s
	prop := proposerFrom(ctx)
	var user string
	var err error
	if prop != nil {
		if err := s.limitProposer(prop, false); err != nil {
			return nil, err
		}
		if len(req.Msg.GetSecrets()) > 0 {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("a proposer does not set a secret"))
		}
		user = prop.id
	} else if user, err = s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	doc, err := netdoc.Parse(req.Msg.GetDocument())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	canon, err := netdoc.Write(doc)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(canon)
	resp := &apiv1.PlanResponse{Document: canon, DocumentHash: h[:]}
	for _, t := range netdoc.Types {
		if doc.Has(t) {
			resp.Types = append(resp.Types, t)
		}
	}
	if prop != nil {
		if _, err := prop.checkTypes(resp.Types); err != nil {
			return nil, err
		}
	}
	tx, err := s.cfg.State.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // a read: nothing to keep
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(number), 0) FROM revisions`).Scan(&resp.BaseRevision); err != nil {
		return nil, err
	}
	cur, err := fsm.ExportDocument(ctx, tx, nil)
	if err != nil {
		return nil, err
	}
	r, err := fsm.NewDocResolver(ctx, tx, s.cfg.Now)
	if err != nil {
		return nil, err
	}
	p, err := netdoc.Diff(cur, doc, r, netdoc.WithSecrets(req.Msg.GetSecrets()...))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if resp.Drift, err = driftStatus(ctx, tx, resp.Types); err != nil {
		return nil, err
	}
	_ = tx.Rollback()
	resp.Operations, resp.Lines, resp.Deletions, resp.Warnings = p.Operations, p.Lines, uint32(p.Deletions), p.Warnings
	resp.Effects = &apiv1.Effects{}
	if len(p.Operations) == 0 {
		if prop != nil {
			forProposer(resp)
		}
		return connect.NewResponse(resp), nil
	}
	if prop == nil {
		if _, err := s.caller(ctx, adminRoles); err != nil {
			resp.Warnings = append(resp.Warnings, "no review: the effects need the role owner or admin")
			return connect.NewResponse(resp), nil
		}
	}
	rv, err := s.previewWith(ctx, user, withSecretPlaceholders(p.Operations), s.cfg.Now().UnixMilli(), true)
	var pe *fsm.PreviewError
	switch {
	case errors.As(err, &pe):
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New(pe.Reason))
	case err != nil:
		return nil, err
	case rv.BaseRevision != resp.BaseRevision:
		return nil, connect.NewError(connect.CodeAborted, errors.New("the network changed during the plan: plan again"))
	}
	resp.Effects = apiEffects(ctx, s.cfg.State, rv)
	if prop != nil {
		forProposer(resp)
	}
	return connect.NewResponse(resp), nil
}

// forProposer removes from a plan what a proposer must not read (S-230, SR-2026-12-09b): the names of the devices and
// the logins. The proposer keeps the lines of its types, the risk and what the approval needs; the human who approves
// reads the full review.
func forProposer(resp *apiv1.PlanResponse) {
	if e := resp.GetEffects(); e != nil {
		e.ReachabilityDiff, e.ChangedHosts, e.NewCertificates, e.Warnings = nil, nil, nil, nil
	}
	for _, ts := range resp.GetDrift() {
		for _, r := range ts.GetRevisions() {
			r.Author = ""
		}
	}
}

// Propose submits a signed change set of a document (plan 43 §4.2): ProposeChangeSet version 3; the state machine
// checks the document (§8.3). Idempotent: an open proposal of the author with the same document hash on the same base
// revision is the answer (a CI job that runs again after a timeout waits for the same change set).
func (c *configService) Propose(ctx context.Context, req *connect.Request[apiv1.ProposeRequest]) (*connect.Response[apiv1.ProposeResponse], error) {
	s := c.s
	prop := proposerFrom(ctx)
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(req.Msg.GetChangeSet().GetBody(), cs); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed change set"))
	}
	var user string
	actor := map[string]any{}
	if prop != nil { // plan 43 §6: the author is the proposer; it does not approve
		if err := s.limitProposer(prop, true); err != nil {
			return nil, err
		}
		if cs.GetProposerId() != prop.id || cs.GetAuthorUserId() != "" || len(req.Msg.GetApprovals()) > 0 {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the author is not this proposer, or an "+
				"approval of a proposer"))
		}
		user, actor["proposer"], actor["kind"] = prop.id, prop.name, "proposer" // plan 79 §4.1: the kind
	} else {
		var err error
		if user, err = s.caller(ctx, adminRoles); err != nil {
			return nil, err
		}
		if cs.GetAuthorUserId() != user || cs.GetProposerId() != "" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the author is not the user of this device"))
		}
		if err := s.changeDevice(ctx, user); err != nil {
			return nil, err
		}
		actor["device"] = deviceFrom(ctx).id
	}
	if h := sha256.Sum256(req.Msg.GetDocument()); len(cs.GetDocumentHash()) == 0 || !bytes.Equal(h[:], cs.GetDocumentHash()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the document is not the document of the change set"))
	}
	if id, ok, err := s.openDocumentProposal(ctx, user, cs); err != nil {
		return nil, err
	} else if ok {
		state, rev, err := s.changeSetState(ctx, id)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&apiv1.ProposeResponse{ChangeSetId: id, State: state, Revision: rev, Existing: true}), nil
	}
	payload, err := proto.Marshal(&raftv1.ProposeChangeSet{ChangeSet: req.Msg.GetChangeSet(), Approvals: req.Msg.GetApprovals(),
		TimeMs: s.cfg.Now().UnixMilli(), Document: req.Msg.GetDocument(), Replace: req.Msg.GetReplace()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 3, Type: raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET,
		Payload: payload, Signer: user})
	if err != nil {
		return nil, err
	}
	// Plan 66 §4: the audit event of a change of the permission.
	identity, _ := s.k8sIdentityFields(ctx)
	var older []string // S-205: the open document proposals that replace withdraws, for their audit records
	if req.Msg.GetReplace() {
		ids, err := s.openDocumentProposals(ctx, user)
		if err != nil {
			return nil, err
		}
		older = ids
	}
	if err := s.apply(ctx, entry); err != nil {
		if connect.CodeOf(err) == connect.CodeFailedPrecondition {
			actor["reason"] = errText(err)
			s.audit(ctx, user, auditChangeRejected, cs.GetId(), actor)
			delete(actor, "reason")
		}
		return nil, err
	}
	state, rev, err := s.changeSetState(ctx, cs.GetId())
	if err != nil {
		return nil, err
	}
	replaced, _ := s.replacedProposals(ctx, older)
	for _, id := range replaced {
		w := maps.Clone(actor)
		w["reason"], w["replaced_by"] = "withdrawn: replaced by a newer proposal", cs.GetId()
		s.audit(ctx, user, auditChangeRejected, id, w)
	}
	actor["operations"], actor["origin"], actor["document"] = len(cs.GetOperations()), cs.GetOrigin(),
		hex.EncodeToString(cs.GetDocumentHash())
	s.audit(ctx, user, auditChangeProposed, cs.GetId(), actor)
	if state == apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		s.auditK8sIdentity(ctx, user, cs.GetId(), identity)
	}
	return connect.NewResponse(&apiv1.ProposeResponse{ChangeSetId: cs.GetId(), State: state, Revision: rev}), nil
}

// replacedProposals are the proposals of ids that a replace rejected: rejected, and without the rejection of an
// approver (S-300: an approver who rejects one at the same time has the own audit record).
func (s *Server) replacedProposals(ctx context.Context, ids []string) ([]string, error) {
	var out []string
	for _, id := range ids {
		var n int
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM change_sets c WHERE c.id = ? AND c.state = 'rejected'
			AND NOT EXISTS (SELECT 1 FROM change_set_approvals a WHERE a.change_set_id = c.id AND a.decision = 'reject')`,
			id).Scan(&n); err != nil {
			return out, err
		}
		if n > 0 {
			out = append(out, id)
		}
	}
	return out, nil
}

// openDocumentProposals are the IDs of the open document proposals of the author (the proposals that
// ProposeChangeSet.replace withdraws).
func (s *Server) openDocumentProposals(ctx context.Context, user string) ([]string, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id FROM change_sets WHERE (author_user_id = ?1 OR proposer_id = ?1)
		AND state = 'proposed' AND document IS NOT NULL`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// openDocumentProposal is an open proposal of the author with the document hash of cs on its base revision.
func (s *Server) openDocumentProposal(ctx context.Context, user string, cs *raftv1.ChangeSet) (string, bool, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, document FROM change_sets WHERE (author_user_id = ?1 OR
		proposer_id = ?1) AND state = 'proposed' AND base_revision = ?2 AND document IS NOT NULL`, user, cs.GetBaseRevision())
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var doc []byte
		if err := rows.Scan(&id, &doc); err != nil {
			return "", false, err
		}
		if h := sha256.Sum256(doc); bytes.Equal(h[:], cs.GetDocumentHash()) {
			return id, true, nil
		}
	}
	return "", false, rows.Err()
}

// withSecretPlaceholders is a copy of the operations for the preview of a plan: a client secret that the client gives
// later (-secret, it seals the value after the plan) gets a placeholder. The review does not depend on its bytes.
func withSecretPlaceholders(ops []*raftv1.Operation) []*raftv1.Operation {
	out := make([]*raftv1.Operation, len(ops))
	for i, op := range ops {
		if p := op.GetPutIdp(); p != nil {
			c := proto.Clone(op).(*raftv1.Operation)
			for _, cl := range c.GetPutIdp().GetClients() {
				if cl.GetAuth() == "secret" && !cl.GetKeepSealed() && len(cl.GetSealedSecret()) == 0 {
					cl.SealedSecret = []byte{0}
				}
			}
			op = c
		}
		out[i] = op
	}
	return out
}

// Status gives the last document of each object type and the drift since it (plan 43 §5.2).
func (c *configService) Status(ctx context.Context, _ *connect.Request[apiv1.StatusRequest]) (*connect.Response[apiv1.StatusResponse], error) {
	s := c.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	tx, err := s.cfg.State.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // a read: nothing to keep
	types, err := driftStatus(ctx, tx, nil)
	if err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	managed, err := fsm.ManagedScopes(ctx, tx, n.id) // plan 43 §7
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.StatusResponse{Types: types, Managed: managed}), nil
}

// driftStatus is fsm.Drift for the API.
func driftStatus(ctx context.Context, tx *sql.Tx, types []string) ([]*apiv1.TypeStatus, error) {
	d, err := fsm.Drift(ctx, tx, types)
	if err != nil {
		return nil, err
	}
	out := make([]*apiv1.TypeStatus, 0, len(d))
	for _, t := range d {
		ts := &apiv1.TypeStatus{Type: t.Type, Revision: t.Revision, DocumentHash: t.DocumentHash, Origin: t.Origin,
			Drifted: t.Drifted, Lines: t.Lines}
		for _, r := range t.Revisions {
			ts.Revisions = append(ts.Revisions, &apiv1.DriftRevision{Number: r.Number, Author: r.Author, TimeMs: r.TimeMs,
				Origin: r.Origin})
		}
		out = append(out, ts)
	}
	return out, nil
}
