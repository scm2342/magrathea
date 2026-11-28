package admin

import (
	"context"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// Backup returns an encrypted backup of the replicated state (ADR-0046; an owner with a step-up).
func (c *Client) Backup(ctx context.Context) (*apiv1.BackupResponse, error) {
	var out *apiv1.BackupResponse
	err := c.Admin(ctx, func(a apiv1connect.AdminServiceClient) error {
		r, err := a.Backup(ctx, connect.NewRequest(&apiv1.BackupRequest{}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// SetBackupRecipients sets the age recipients of the backups (operation 47, critical).
func (c *Client) SetBackupRecipients(ctx context.Context, recipients []string) (uint64, error) {
	return c.Submit(ctx, Op(&raftv1.SetBackupRecipients{Recipients: recipients}))
}
