package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// configService is the declarative configuration (plan 43, ADR-0073).
type configService struct{ s *Server }

// Export gives the canonical network document of the current revision (plan 43 §3.2): the roles owner, admin,
// approver and viewer. The document and the revision come from one read of the state.
func (c *configService) Export(ctx context.Context, req *connect.Request[apiv1.ExportRequest]) (*connect.Response[apiv1.ExportResponse], error) {
	s := c.s
	if _, err := s.caller(ctx, readRoles); err != nil {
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
	d, err := fsm.ExportDocument(ctx, tx, req.Msg.GetTypes())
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
	user, err := s.caller(ctx, readRoles)
	if err != nil {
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
	p, err := netdoc.Diff(cur, doc, r)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	_ = tx.Rollback()
	resp.Operations, resp.Lines, resp.Deletions, resp.Warnings = p.Operations, p.Lines, uint32(p.Deletions), p.Warnings
	resp.Effects = &apiv1.Effects{}
	if len(p.Operations) == 0 {
		return connect.NewResponse(resp), nil
	}
	if _, err := s.caller(ctx, adminRoles); err != nil {
		resp.Warnings = append(resp.Warnings, "no review: the effects need the role owner or admin")
		return connect.NewResponse(resp), nil
	}
	rv, err := s.preview(ctx, user, p.Operations, s.cfg.Now().UnixMilli())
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
	return connect.NewResponse(resp), nil
}
