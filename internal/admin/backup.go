package admin

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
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

// BackupStatus returns the status of the automatic backups (plan 44 §3.10; each user with a role; never a secret).
func (c *Client) BackupStatus(ctx context.Context) (*apiv1.GetBackupStatusResponse, error) {
	var out *apiv1.GetBackupStatusResponse
	err := c.Admin(ctx, func(a apiv1connect.AdminServiceClient) error {
		r, err := a.GetBackupStatus(ctx, connect.NewRequest(&apiv1.GetBackupStatusRequest{}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// RunBackup asks the leader for an automatic backup now (an owner with a step-up).
func (c *Client) RunBackup(ctx context.Context) error {
	return c.Admin(ctx, func(a apiv1connect.AdminServiceClient) error {
		_, err := a.RunBackup(ctx, connect.NewRequest(&apiv1.RunBackupRequest{}))
		return err
	})
}

// BackupTargetID returns the ID of the target with the name (applied or waiting), or a new ID.
func BackupTargetID(st *apiv1.GetBackupStatusResponse, name string) (string, bool, error) {
	for _, t := range st.GetTargets() {
		for _, v := range []*raftv1.BackupTarget{t.GetTarget(), t.GetPending()} {
			if v.GetName() == name {
				return v.GetId(), true, nil
			}
		}
	}
	id, err := ids.New(ids.BackupTarget, time.Now())
	return id, false, err
}

// BackupTargetOp is the operation that sets a target (plan 44 §3.1): the secret (the S3 secret access key or the
// WebDAV password) is sealed here to the credential key, so that only the credential nodes can read it. t.Id: empty
// for a new target or the ID of the target with the same name.
func (c *Client) BackupTargetOp(ctx context.Context, t *raftv1.BackupTarget, secret []byte) (*raftv1.Operation, error) {
	t = proto.Clone(t).(*raftv1.BackupTarget)
	if t.GetId() == "" {
		st, err := c.BackupStatus(ctx)
		if err != nil {
			return nil, err
		}
		if t.Id, _, err = BackupTargetID(st, t.GetName()); err != nil {
			return nil, err
		}
	}
	if t.GetKind() != "spool" {
		if len(secret) == 0 {
			return nil, errors.New("admin: a remote target needs its secret (the S3 secret access key or the WebDAV password)")
		}
		pub, err := c.credentialKey(ctx)
		if err != nil {
			return nil, err
		}
		if t.SealedSecret, err = credential.SealFor(pub, credential.PurposeBackupTarget, t.GetId(), secret); err != nil {
			return nil, err
		}
	}
	return Op(&raftv1.SetBackupTarget{Target: t}), nil
}

// BackupLines are the lines of the status for the CLI and the TUI.
func BackupLines(st *apiv1.GetBackupStatusResponse, now time.Time) []string {
	on := "off"
	if st.GetEnabled() {
		on = "on"
	}
	d := func(ms int64) string { return DurationText(time.Duration(ms) * time.Millisecond) }
	out := []string{fmt.Sprintf("Automatic backups: %s (interval %s, maximum age %s, waiting time %s)", on, d(st.GetIntervalMs()),
		d(st.GetMaxAgeMs()), d(st.GetWaitingMs()))}
	out = append(out, fmt.Sprintf("Recipients: %d", len(st.GetRecipients())))
	for _, r := range st.GetRecipients() {
		out = append(out, "  "+r)
	}
	if until := st.GetRecipientsPendingUntilMs(); until > 0 {
		out = append(out, fmt.Sprintf("  NOTICE: new recipients; the remote uploads wait until %s (cancel: magrathea admin "+
			"backup target cancel recipients)", time.UnixMilli(until).UTC().Format(time.RFC3339)))
	}
	if len(st.GetTargets()) == 0 {
		out = append(out, "No targets (magrathea admin backup target put).")
	}
	for _, t := range st.GetTargets() {
		v := t.GetTarget()
		if v == nil {
			v = t.GetPending()
		}
		out = append(out, fmt.Sprintf("Target %s (%s): %s", v.GetName(), TargetLocation(v), t.GetState()))
		if p := t.GetPending(); p != nil {
			out = append(out, fmt.Sprintf("  NOTICE: a change waits until %s: %s (change set %s; cancel: magrathea admin backup "+
				"target cancel %s)", time.UnixMilli(t.GetPendingUntilMs()).UTC().Format(time.RFC3339), TargetLocation(p),
				t.GetPendingChangeSetId(), v.GetName()))
		}
		switch g := t.GetLastGood(); {
		case g != nil:
			out = append(out, fmt.Sprintf("  newest good backup: %s ago (%s, revision %d, %d bytes, by %s)",
				now.Sub(time.UnixMilli(g.GetTimeMs())).Round(time.Minute), g.GetObject(), g.GetRevision(), g.GetSize(), g.GetNodeId()))
		case t.GetState() != "pending":
			out = append(out, "  no good backup yet")
		}
		if l := t.GetLast(); l != nil && l.GetResult() != "ok" {
			out = append(out, fmt.Sprintf("  the last upload failed %s ago: %s", now.Sub(time.UnixMilli(l.GetTimeMs())).Round(time.Minute),
				l.GetReason()))
		}
		if c := t.GetLastCheck(); c != nil {
			res := c.GetResult()
			if c.GetReason() != "" {
				res += " (" + c.GetReason() + ")"
			}
			out = append(out, fmt.Sprintf("  the check of a second node: %s, %s ago", res, now.Sub(time.UnixMilli(c.GetTimeMs())).Round(time.Minute)))
		} else if v.GetKind() != "spool" {
			out = append(out, "  the check of a second node: not checked yet")
		}
		for _, w := range t.GetWarnings() {
			out = append(out, "  Warning: "+w)
		}
	}
	for _, w := range st.GetWarnings() {
		out = append(out, "Warning: "+w)
	}
	return out
}

// TargetLocation is the location of a target in clear (plan 44 §3.1).
func TargetLocation(t *raftv1.BackupTarget) string {
	switch t.GetKind() {
	case "s3":
		return fmt.Sprintf("s3 %s, bucket %s, prefix %q, region %s, key %s", t.GetEndpoint(), t.GetBucket(), t.GetPrefix(),
			t.GetRegion(), t.GetAccessKey())
	case "webdav":
		return fmt.Sprintf("webdav %s, user %s", t.GetEndpoint(), t.GetAccessKey())
	}
	return "spool: the spool folder of the leader"
}

// Approvals returns the approval requirements of the network (plan 50): the active table, a lowering that waits, and
// the classes that the network can not satisfy.
func (c *Client) Approvals(ctx context.Context) (*apiv1.GetApprovalsResponse, error) {
	var out *apiv1.GetApprovalsResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.GetApprovals(ctx, connect.NewRequest(&apiv1.GetApprovalsRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}
