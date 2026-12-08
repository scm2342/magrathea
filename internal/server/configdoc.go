package server

import (
	"context"
	"crypto/sha256"
	"database/sql"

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
