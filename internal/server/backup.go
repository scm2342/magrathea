package server

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	"github.com/scm2342/magrathea/internal/backup"
	"github.com/scm2342/magrathea/internal/fsm"
)

// auditBackup: an owner made a backup of the state (ADR-0046).
const auditBackup = "backup.made"

// SetBackup sets the source of the backups of this node (servernode: the checkpoint, the attestations of the
// voters and the entries; ADR-0046).
func (s *Server) SetBackup(f func(ctx context.Context) (*backupv1.Backup, error)) { s.backup.Store(&f) }

// Backup is AdminService.Backup: an owner with a step-up gets the backup, encrypted to the recipients of the
// network.
func (a *adminService) Backup(ctx context.Context, _ *connect.Request[apiv1.BackupRequest]) (*connect.Response[apiv1.BackupResponse], error) {
	s := a.s
	if _, err := requireSession(ctx, true, s.cfg.Now()); err != nil {
		return nil, err
	}
	user, err := s.caller(ctx, []string{"owner"})
	if err != nil {
		return nil, err
	}
	recipients, err := fsm.BackupRecipients(ctx, s.cfg.State)
	if err != nil {
		return nil, err
	}
	if len(recipients) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("the network has no backup recipients: magrathea admin backup recipients <age1...>"))
	}
	f := s.backup.Load()
	if f == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("this node makes no backups"))
	}
	b, err := (*f)(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	enc, err := backup.Encrypt(b, recipients)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, user, auditBackup, s.cfg.NodeID, map[string]any{"checkpoint": b.GetCheckpointIndex(),
		"last": b.GetLastIndex()})
	return connect.NewResponse(&apiv1.BackupResponse{Backup: enc, CheckpointIndex: b.GetCheckpointIndex(),
		LastIndex: b.GetLastIndex(), NodeId: s.cfg.NodeID}), nil
}
