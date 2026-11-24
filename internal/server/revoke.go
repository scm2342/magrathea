package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// RevokeDeviceLocal revokes a device without quorum (plans/07, `magrathea admin device revoke -local`). The caller
// is an owner or admin with a step-up; the statement is signed by the calling device. This node blocks the device
// at once (blocklist, renewals); the statement goes to the cluster now, or when quorum returns. A revocation only
// removes access: it needs no four-eyes.
func (a *adminService) RevokeDeviceLocal(ctx context.Context, req *connect.Request[apiv1.RevokeDeviceLocalRequest]) (*connect.Response[apiv1.RevokeDeviceLocalResponse], error) {
	s := a.s
	sess, err := requireSession(ctx, true, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	if _, err := s.caller(ctx, adminRoles); err != nil {
		return nil, err
	}
	signed := req.Msg.GetRevocation()
	r := &raftv1.LocalRevocation{}
	if err := proto.Unmarshal(signed.GetBody(), r); err != nil || r.GetVersion() != 1 {
		return nil, invalid("malformed revocation")
	}
	dev := deviceFrom(ctx)
	if r.GetUserId() != sess.GetUserId() || dev == nil {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the revocation is not of the calling user"))
	}
	if err := sign.VerifyAll(sign.PurposeRevokeLocal, signed, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: dev.key}); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the revocation is not signed by the calling device"))
	}
	if d := s.cfg.Now().UnixMilli() - r.GetTimeMs(); d < -enrollSkew.Milliseconds() || d > enrollSkew.Milliseconds() {
		return nil, invalid("time outside the permitted clock difference")
	}
	var n int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE id = ?`, r.GetDeviceId()).Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 && !s.isQueued(ctx, r.GetDeviceId()) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no device "+r.GetDeviceId()))
	}
	raw, err := proto.Marshal(signed)
	if err != nil {
		return nil, err
	}
	if err := s.addLocalRevocation(ctx, r.GetDeviceId(), raw, r.GetUserId()); err != nil {
		return nil, err
	}
	s.audit(ctx, r.GetUserId(), "device.revoked_local", r.GetDeviceId(), map[string]any{"device": dev.id})
	done, _ := s.replayRevocations(ctx)
	return connect.NewResponse(&apiv1.RevokeDeviceLocalResponse{Committed: done}), nil
}

// addLocalRevocation stores a local revocation (raw nil: by root on the node, without a statement).
func (s *Server) addLocalRevocation(ctx context.Context, deviceID string, raw []byte, by string) error {
	_, err := s.cfg.Local.ExecContext(ctx, `INSERT INTO local_revocations VALUES (?, ?, ?, ?, NULL, NULL)
		ON CONFLICT (device_id) DO UPDATE SET revocation = coalesce(excluded.revocation, revocation), by_user = excluded.by_user`,
		deviceID, raw, by, s.cfg.Now().UnixMilli())
	if err == nil {
		s.log.Warn("device revoked on this node (local revocation)", "device", deviceID, "by", by)
	}
	return err
}

// locallyRevoked returns the devices of the local revocations that the state has not revoked yet.
func (s *Server) locallyRevoked(ctx context.Context) (map[string]bool, error) {
	ids, err := column(ctx, s.cfg.Local, `SELECT device_id FROM local_revocations`)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, id := range ids {
		var state string
		err := s.cfg.State.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ?`, id).Scan(&state)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if state != "revoked" {
			out[id] = true
		}
	}
	return out, nil
}

// replayRevocations sends the signed local revocations to the cluster (RevokeDeviceLocal). It reports whether all
// are committed. A revocation by root has no statement: it stays, with an alert, until the state has the device
// revoked.
func (s *Server) replayRevocations(ctx context.Context) (bool, error) {
	rows, err := s.cfg.Local.QueryContext(ctx, `SELECT device_id, revocation FROM local_revocations
		WHERE committed_ms IS NULL AND revocation IS NOT NULL`)
	if err != nil {
		return false, err
	}
	type pending struct {
		id  string
		raw []byte
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.raw); err != nil {
			rows.Close()
			return false, err
		}
		todo = append(todo, p)
	}
	rows.Close()
	for _, p := range todo {
		signed := &signv1.Signed{}
		if err := proto.Unmarshal(p.raw, signed); err != nil {
			return false, err
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_LOCAL,
			&raftv1.RevokeDeviceLocal{Revocation: signed})
		if err != nil {
			return false, err
		}
		res, err := s.cfg.Raft.Apply(ctx, entry)
		if err != nil {
			return false, nil // no quorum yet
		}
		reason := sql.NullString{}
		if res.Rejected() {
			reason = sql.NullString{String: res.Reason, Valid: true}
			s.log.Error("local revocation rejected by the cluster; this node still blocks the device", "device", p.id,
				"reason", res.Reason)
			s.metrics.alerts.WithLabelValues("local_revocation_rejected").Inc()
		}
		if _, err := s.cfg.Local.ExecContext(ctx, `UPDATE local_revocations SET committed_ms = ?, error = ? WHERE device_id = ?`,
			s.cfg.Now().UnixMilli(), reason, p.id); err != nil {
			return false, err
		}
	}
	open, err := s.locallyRevoked(ctx)
	if err != nil {
		return false, err
	}
	return len(open) == 0, nil
}

// errLocallyRevoked is the answer to a device that this node revoked locally.
func errLocallyRevoked(id string) error {
	return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("device %s is revoked on this node", id))
}
