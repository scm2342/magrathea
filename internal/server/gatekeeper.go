package server

// The API of a gatekeeper (release 0.60, plan 79 §4.2, §4.3, ADR-0105): only a signed request with the key of an
// active gatekeeper reaches the GatekeeperService (the allow-list of the kind, machine.go). The server checks the form
// and the signature of a batch, submits it, and gives the result of each entry from the state after the apply. The
// state machine of each node checks the batch again (the signature, the network, the time); this node can not make or
// change a verdict.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/ratelimit"
	"github.com/scm2342/magrathea/internal/sign"
)

// gatekeeperProcedures are the procedures that a gatekeeper can call (plan 79 §4.2).
var gatekeeperProcedures = map[string]bool{
	apiv1connect.GatekeeperServiceSetVerdictsProcedure:   true,
	apiv1connect.GatekeeperServiceListVerdictsProcedure:  true,
	apiv1connect.GatekeeperServiceListScopeProcedure:     true,
	apiv1connect.GatekeeperServiceGetGatekeeperProcedure: true,
	apiv1connect.GatekeeperServiceGetChainProcedure:      true,
	apiv1connect.GatekeeperServiceListPresenceProcedure:  true,
}

// The limits of a gatekeeper on each node (plan 79 §4.13): 120 calls in one hour, of which 60 SetVerdicts.
var (
	gatekeeperCalls = &ratelimit.Bucket{Burst: 120, Every: 30 * time.Second}
	gatekeeperSets  = &ratelimit.Bucket{Burst: 60, Every: time.Minute}
)

type gatekeeperService struct{ s *Server }

// gatekeeper returns the gatekeeper of the request after the gate and the rate limits; each other caller is refused.
func (s *Server) gatekeeper(ctx context.Context, set bool) (*machineCaller, error) {
	m, _ := ctx.Value(machineKey{}).(*machineCaller)
	if m == nil || m.kind != machine.Gatekeeper {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only a gatekeeper calls this procedure"))
	}
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureGatekeeper); err != nil {
		return nil, err
	} else if !on {
		return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("the gatekeepers need the feature %s on all "+
			"server nodes", fsm.FeatureGatekeeper))
	}
	now := s.cfg.Now()
	wait := gatekeeperCalls.Allow(m.id, now)
	if wait == 0 && set {
		wait = gatekeeperSets.Allow(m.id, now)
	}
	if wait > 0 {
		s.metrics.limited.WithLabelValues("gatekeeper").Inc()
		return nil, tooMany(wait)
	}
	return m, nil
}

// SetVerdicts submits a signed batch (plan 79 §4.3).
func (g *gatekeeperService) SetVerdicts(ctx context.Context, req *connect.Request[apiv1.SetVerdictsRequest]) (*connect.Response[apiv1.SetVerdictsResponse], error) {
	s := g.s
	m, err := s.gatekeeper(ctx, true)
	if err != nil {
		return nil, err
	}
	batch := req.Msg.GetBatch()
	if len(batch.GetBody()) > machine.MaxVerdictBatchBytes {
		return nil, s.refusedBatch(m, "form", connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("the batch has more than %d bytes", machine.MaxVerdictBatchBytes)))
	}
	b := &signv1.GatekeeperVerdictBatch{}
	if err := proto.Unmarshal(batch.GetBody(), b); err != nil {
		return nil, s.refusedBatch(m, "form", connect.NewError(connect.CodeInvalidArgument,
			errors.New("malformed batch of verdicts")))
	}
	if err := machine.CheckVerdictBatch(b); err != nil {
		return nil, s.refusedBatch(m, "form", connect.NewError(connect.CodeInvalidArgument, err))
	}
	if b.GetGatekeeperId() != m.id {
		return nil, s.refusedBatch(m, "gatekeeper", connect.NewError(connect.CodePermissionDenied,
			errors.New("the batch is of another gatekeeper")))
	}
	if err := sign.VerifyAll(sign.PurposeGatekeeperVerdict, batch, m.key); err != nil {
		return nil, s.refusedBatch(m, "signature", connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("the signature of the batch: %w", err)))
	}
	if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_GATEKEEPER_VERDICTS,
		&raftv1.GatekeeperVerdicts{Batch: batch}); err != nil {
		var ce *connect.Error
		if errors.As(err, &ce) && ce.Code() == connect.CodeFailedPrecondition {
			if now, terr := fsm.StateTime(ctx, s.cfg.State); terr == nil {
				ce.Meta().Set(machine.StateTimeHeader, strconv.FormatInt(now, 10))
			}
			reason := "state"
			if strings.Contains(ce.Message(), "the time of the batch") {
				reason = "time"
			}
			return nil, s.refusedBatch(m, reason, ce)
		}
		return nil, err
	}
	resp := &apiv1.SetVerdictsResponse{}
	for _, v := range b.GetVerdicts() {
		r := machine.CheckVerdict(v, b.GetTimeMs())
		if r == "" {
			// The state machine writes a row for each entry of a known device, and no change removes a row of a
			// verdict: no row is an unknown device. A row with another time is of a later batch of this gatekeeper
			// (the times rise): the entry was applied, and a newer verdict replaced it before this read.
			var rowTime int64
			err := s.cfg.State.QueryRowContext(ctx, `SELECT result, time_ms FROM gatekeeper_verdicts WHERE gatekeeper_id = ?
				AND device_id = ?`, m.id, v.GetDeviceId()).Scan(&r, &rowTime)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				r = machine.VerdictUnknownDevice
			case err != nil:
				return nil, err
			case rowTime != b.GetTimeMs():
				r = machine.VerdictSuperseded
			}
		}
		resp.Results = append(resp.Results, &apiv1.VerdictResult{DeviceId: v.GetDeviceId(), Result: r})
		s.metrics.verdict(m.name, r) // plan 79 §4.10
	}
	if resp.StateTimeMs, err = fsm.StateTime(ctx, s.cfg.State); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// refusedBatch counts and logs a batch that this node or the state machine refused (S-689, SR-2027-01-02), and returns
// err. The reasons: form, gatekeeper (the batch of another one), signature, time (old, repeated or in the future) and
// state (each other refusal of the state machine). A time that the other system did not use can show a stolen token.
func (s *Server) refusedBatch(m *machineCaller, reason string, err error) error {
	s.metrics.refusedBatches.WithLabelValues(m.name, reason).Inc()
	s.log.Warn("a batch of verdicts was refused", "gatekeeper", m.name, "reason", reason, "error", err)
	return err
}

// ListVerdicts gives the last verdicts of the gatekeeper.
func (g *gatekeeperService) ListVerdicts(ctx context.Context, req *connect.Request[apiv1.ListVerdictsRequest]) (*connect.Response[apiv1.ListVerdictsResponse], error) {
	s := g.s
	m, err := s.gatekeeper(ctx, false)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, d := range req.Msg.GetDeviceIds() {
		want[d] = true
	}
	if len(want) > machine.MaxVerdicts {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("at most %d devices", machine.MaxVerdicts))
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT v.device_id, v.state, v.reason, v.text, v.time_ms, v.end_ms,
		v.result, v.changed_ms, EXISTS (SELECT 1 FROM gatekeeper_causes c
			WHERE c.gatekeeper_id = v.gatekeeper_id AND c.device_id = v.device_id)
		FROM gatekeeper_verdicts v WHERE v.gatekeeper_id = ? ORDER BY v.device_id`, m.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListVerdictsResponse{}
	for rows.Next() {
		v := &apiv1.VerdictRecord{}
		if err := rows.Scan(&v.DeviceId, &v.State, &v.Reason, &v.Text, &v.TimeMs, &v.EndMs, &v.Result, &v.ChangedMs,
			&v.Cause); err != nil {
			return nil, err
		}
		if len(want) == 0 || want[v.GetDeviceId()] {
			resp.Verdicts = append(resp.Verdicts, v)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if resp.StateTimeMs, err = fsm.StateTime(ctx, s.cfg.State); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// ListScope gives the devices of the scope (plan 79 §4.11): the ID, the name, the state, the key and whether this
// gatekeeper restricts the device. The causes of the documents and of the other gatekeepers are not its data (S-677).
func (g *gatekeeperService) ListScope(ctx context.Context, _ *connect.Request[apiv1.ListScopeRequest]) (*connect.Response[apiv1.ListScopeResponse], error) {
	s := g.s
	m, err := s.gatekeeper(ctx, false)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT d.id, d.name, d.state, d.key_epoch, d.signing_key_id,
		EXISTS (SELECT 1 FROM gatekeeper_causes x WHERE x.gatekeeper_id = c.gatekeeper_id AND x.device_id = c.device_id)
		FROM gatekeeper_scope c JOIN devices d ON d.id = c.device_id
		WHERE c.gatekeeper_id = ? ORDER BY d.name, d.id`, m.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListScopeResponse{}
	for rows.Next() {
		d := &apiv1.ScopeDevice{}
		var keyID []byte
		if err := rows.Scan(&d.DeviceId, &d.Name, &d.State, &d.KeyEpoch, &keyID, &d.Restricted); err != nil {
			return nil, err
		}
		var id sign.KeyID
		copy(id[:], keyID)
		d.KeyId = id.String()
		resp.Devices = append(resp.Devices, d)
	}
	return connect.NewResponse(resp), rows.Err()
}

// GetGatekeeper gives the settings and the state of the gatekeeper.
func (g *gatekeeperService) GetGatekeeper(ctx context.Context, _ *connect.Request[apiv1.GetGatekeeperRequest]) (*connect.Response[apiv1.GetGatekeeperResponse], error) {
	s := g.s
	m, err := s.gatekeeper(ctx, false)
	if err != nil {
		return nil, err
	}
	r := &apiv1.GetGatekeeperResponse{}
	var paused sql.NullInt64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT g.id, g.name, g.scope_kind, coalesce(gr.name, p.name, ''), g.mode,
		g.paused_ms, g.expires_ms, g.last_time_ms, g.help, g.presence FROM gatekeepers g
		LEFT JOIN groups gr ON g.scope_kind = 'group' AND gr.id = g.scope_id
		LEFT JOIN profiles p ON g.scope_kind = 'profile' AND p.id = g.scope_id WHERE g.id = ?`, m.id).Scan(&r.Id, &r.Name,
		&r.ScopeKind, &r.ScopeName, &r.Mode, &paused, &r.ExpiresMs, &r.LastTimeMs, &r.Help, &r.Presence); err != nil {
		return nil, err
	}
	r.Paused = paused.Valid
	if r.StateTimeMs, err = fsm.StateTime(ctx, s.cfg.State); err != nil {
		return nil, err
	}
	return connect.NewResponse(r), nil
}

// GetChain gives the manifest chain from version 1 (the chain file of a verifier of a proof).
func (g *gatekeeperService) GetChain(ctx context.Context, _ *connect.Request[apiv1.GetChainRequest]) (*connect.Response[apiv1.GetChainResponse], error) {
	s := g.s
	if _, err := s.gatekeeper(ctx, false); err != nil {
		return nil, err
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetChainResponse{Chain: &signv1.ManifestChain{Manifests: chain.Signed(0)}}), nil
}

// ListPresence gives, for each device of the scope, when the server nodes last saw it (plan 79 §4.9): only with the
// right presence of the gatekeeper and the view of the connected devices on in the network (personal data). The time
// is rounded down to PresenceInterval, the precision of the reports; a revoked device has none.
func (g *gatekeeperService) ListPresence(ctx context.Context, _ *connect.Request[apiv1.ListPresenceRequest]) (*connect.Response[apiv1.ListPresenceResponse], error) {
	s := g.s
	m, err := s.gatekeeper(ctx, false)
	if err != nil {
		return nil, err
	}
	var right bool
	var networkID string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT presence, network_id FROM gatekeepers WHERE id = ?`, m.id).
		Scan(&right, &networkID); err != nil {
		return nil, err
	}
	if !right {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the gatekeeper has not the right "+
			"presence (an admin sets it: magrathea admin gatekeeper set -presence)"))
	}
	if on, err := fsm.PresenceOn(ctx, s.cfg.State, networkID); err != nil {
		return nil, err
	} else if !on {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the view of the connected devices is "+
			"off in the network"))
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT c.device_id, CASE WHEN d.state = 'revoked' THEN 0
		ELSE coalesce((SELECT max(p.seen_ms) FROM device_presence p WHERE p.device_id = c.device_id), 0) END
		FROM gatekeeper_scope c JOIN devices d ON d.id = c.device_id WHERE c.gatekeeper_id = ? ORDER BY c.device_id`, m.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListPresenceResponse{}
	step := PresenceInterval.Milliseconds()
	for rows.Next() {
		d := &apiv1.DevicePresence{}
		if err := rows.Scan(&d.DeviceId, &d.SeenMs); err != nil {
			return nil, err
		}
		d.SeenMs -= d.SeenMs % step
		resp.Devices = append(resp.Devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if resp.StateTimeMs, err = fsm.StateTime(ctx, s.cfg.State); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}
