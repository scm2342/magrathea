package server

// The proposers (release 0.40, plan 43 §6): a CI job authenticates with signed requests of the key of its proposer
// token. The server finds the key in the table of the proposers when no device has the key ID, and accepts only the
// five procedures of §6.2 (an allow-list: each other procedure is refused, fail closed). The state machine checks
// the signature of each change set and the object types again.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ratelimit"
	"github.com/scm2342/magrathea/internal/sign"
)

// proposerCaller is the proposer of a signed request.
type proposerCaller struct {
	id, name string
	types    []string
}

type proposerKey struct{}

// proposerFrom is the proposer of the request (nil: a device).
func proposerFrom(ctx context.Context) *proposerCaller {
	p, _ := ctx.Value(proposerKey{}).(*proposerCaller)
	return p
}

// proposerProcedures are the procedures that a proposer can call (plan 43 §6.2).
var proposerProcedures = map[string]bool{
	apiv1connect.ConfigServiceExportProcedure:      true,
	apiv1connect.ConfigServicePlanProcedure:        true,
	apiv1connect.ConfigServiceProposeProcedure:     true,
	apiv1connect.ConfigServiceGetProposalProcedure: true,
	apiv1connect.ConfigServiceWithdrawProcedure:    true,
}

// The limits of a proposer on each node (plan 43 §6.5): 60 calls in an hour, of which 12 proposals. The polls of the
// state of a proposal have their own bucket (S-234, SR-2026-12-09b): 120 in an hour, so that a CI job that waits
// (`config propose -wait` polls each minute) does not stop the other calls.
var (
	proposerCalls    = &ratelimit.Bucket{Burst: 60, Every: time.Minute}
	proposerProposes = &ratelimit.Bucket{Burst: 12, Every: 5 * time.Minute}
	proposerPolls    = &ratelimit.Bucket{Burst: 20, Every: 30 * time.Second}
)

// limitPoll applies the limit of the polls of a proposer.
func (s *Server) limitPoll(p *proposerCaller) error {
	if wait := proposerPolls.Allow(p.id, s.cfg.Now()); wait > 0 {
		s.metrics.limited.WithLabelValues("proposer").Inc()
		return tooMany(wait)
	}
	return nil
}

// lookupProposer finds the active proposer with the key ID (a signed request without a device).
func (s *Server) lookupProposer(ctx context.Context, id sign.KeyID) (*proposerCaller, sign.PublicKey, error) {
	var pub []byte
	var types string
	p := &proposerCaller{}
	err := s.cfg.State.QueryRowContext(ctx, `SELECT id, name, public_key, types FROM proposers WHERE key_id = ?
		AND revoked_ms IS NULL AND expires_ms > ?`, id.String(), s.cfg.Now().UnixMilli()).Scan(&p.id, &p.name, &pub, &types)
	if err != nil {
		return nil, sign.PublicKey{}, err
	}
	if types != "" {
		p.types = strings.Split(types, ",")
	}
	return p, sign.DeviceKey(pub), nil
}

// proposerTypes checks the object types of a request of a proposer: each in its types; empty: all its types.
func (p *proposerCaller) checkTypes(types []string) ([]string, error) {
	if len(types) == 0 {
		return p.types, nil
	}
	for _, t := range types {
		if !slices.Contains(p.types, t) {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("the object type %s is not a type of the "+
				"proposer %s (%s)", t, p.name, strings.Join(p.types, ", ")))
		}
	}
	return types, nil
}

// limitProposer applies the rate limits of a proposer.
func (s *Server) limitProposer(p *proposerCaller, propose bool) error {
	now := s.cfg.Now()
	if wait := proposerCalls.Allow(p.id, now); wait > 0 {
		s.metrics.limited.WithLabelValues("proposer").Inc()
		return tooMany(wait)
	}
	if propose {
		if wait := proposerProposes.Allow(p.id, now); wait > 0 {
			s.metrics.limited.WithLabelValues("proposer").Inc()
			return tooMany(wait)
		}
	}
	return nil
}

// GetProposal gives the state of an own change set of the caller (a user or a proposer, plan 43 §4.2).
func (c *configService) GetProposal(ctx context.Context, req *connect.Request[apiv1.GetProposalRequest]) (*connect.Response[apiv1.GetProposalResponse], error) {
	s := c.s
	var author, proposer string
	if p := proposerFrom(ctx); p != nil {
		if err := s.limitPoll(p); err != nil {
			return nil, err
		}
		proposer = p.id
	} else {
		user, err := s.caller(ctx, adminRoles)
		if err != nil {
			return nil, err
		}
		author = user
	}
	var n int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM change_sets WHERE id = ? AND
		((author_user_id = ? AND ? <> '') OR (proposer_id = ? AND ? <> ''))`, req.Msg.GetChangeSetId(), author, author,
		proposer, proposer).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no own change set "+req.Msg.GetChangeSetId()))
	}
	state, rev, err := s.changeSetState(ctx, req.Msg.GetChangeSetId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetProposalResponse{State: state, Revision: rev}
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM change_set_approvals WHERE change_set_id = ?1
		AND decision = 'approve'), hash, base_revision FROM change_sets WHERE id = ?1`, req.Msg.GetChangeSetId()).
		Scan(&resp.Approvals, &resp.ChangeSetHash, &resp.BaseRevision); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// Withdraw submits the rejection of a proposer of its own open change set (plan 43 §4.2). A user withdraws with
// magrathea change reject.
func (c *configService) Withdraw(ctx context.Context, req *connect.Request[apiv1.WithdrawRequest]) (*connect.Response[apiv1.WithdrawResponse], error) {
	s := c.s
	p := proposerFrom(ctx)
	if p == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("a user withdraws a proposal with "+
			"magrathea change reject"))
	}
	if err := s.limitProposer(p, false); err != nil {
		return nil, err
	}
	body := &raftv1.Approval{}
	if err := proto.Unmarshal(req.Msg.GetApproval().GetBody(), body); err != nil || body.GetProposerId() != p.id ||
		body.GetDecision() != raftv1.Approval_DECISION_REJECT {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("not a rejection of this proposer"))
	}
	payload, err := proto.Marshal(&raftv1.ApproveChangeSet{Approval: req.Msg.GetApproval(), TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPROVE_CHANGE_SET,
		Payload: payload, Signer: p.id})
	if err != nil {
		return nil, err
	}
	if err := s.apply(ctx, entry); err != nil {
		return nil, err
	}
	var id string
	_ = s.cfg.State.QueryRowContext(ctx, `SELECT id FROM change_sets WHERE hash = ?`, body.GetChangeSetHash()).Scan(&id)
	s.audit(ctx, p.id, auditChangeRejected, id, map[string]any{"proposer": p.name, "reason": "withdrawn by the proposer"})
	return connect.NewResponse(&apiv1.WithdrawResponse{}), nil
}

// ListProposers gives the proposers of the network (the reading roles; never a key).
func (c *configService) ListProposers(ctx context.Context, _ *connect.Request[apiv1.ListProposersRequest]) (*connect.Response[apiv1.ListProposersResponse], error) {
	s := c.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT p.id, p.name, p.types, coalesce(u.login, ''), p.created_ms,
		p.expires_ms, p.revoked_ms FROM proposers p LEFT JOIN users u ON u.id = p.created_by ORDER BY p.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListProposersResponse{}
	for rows.Next() {
		p := &apiv1.Proposer{}
		var types string
		var revoked sql.NullInt64
		if err := rows.Scan(&p.Id, &p.Name, &types, &p.CreatedBy, &p.CreatedMs, &p.ExpiresMs, &revoked); err != nil {
			return nil, err
		}
		if types != "" {
			p.Types = strings.Split(types, ",")
		}
		p.RevokedMs = revoked.Int64
		resp.Proposers = append(resp.Proposers, p)
	}
	return connect.NewResponse(resp), rows.Err()
}
