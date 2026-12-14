package server

// The API of the automatic backups (release 0.37, plan 44 §3.10): the status for each user with a role (never a
// secret), and admin backup run (an owner with a step-up).

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/agekey"
	"github.com/scm2342/magrathea/internal/fsm"
	"google.golang.org/protobuf/proto"
)

// auditBackupRun: an owner asked for a backup now.
const auditBackupRun = "backup.run_requested"

// The warnings of the targets (plan 44 §3.6, §3.10; question 332).
const (
	warnWebDAV     = "the credentials of the nodes can delete and change the backups on this WebDAV target"
	warnNoLock     = "the bucket is not marked with versioning and object lock: a compromised node can delete the backups"
	warnNoCheck    = "the check of a second node is off: a missing backup is not found"
	warnOneOwner   = "the network has one owner: that owner alone can send the state to a new remote target after the waiting time; give the network a second owner"
	warnNoCredNode = "a voter is not a credential node: when it is the leader, it sends only to the spool target"
)

func (a *adminService) GetBackupStatus(ctx context.Context, _ *connect.Request[apiv1.GetBackupStatusRequest]) (*connect.Response[apiv1.GetBackupStatusResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := BackupStatus(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// BackupStatus is the status of the automatic backups from the state (the API, and the frontends of a node).
func BackupStatus(ctx context.Context, q fsm.Querier, networkID string) (*apiv1.GetBackupStatusResponse, error) {
	pol, err := fsm.LoadBackupPolicy(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetBackupStatusResponse{Enabled: pol.Enabled, IntervalMs: pol.IntervalMs, MaxAgeMs: pol.MaxAgeMs,
		WaitingMs: pol.WaitMs}
	if resp.Recipients, err = fsm.BackupRecipients(ctx, q); err != nil {
		return nil, err
	}
	// Question 457: the warning only with the gate; before it the network accepts only X25519 recipients (S-320).
	var pq int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`, fsm.FeaturePQBackup).
		Scan(&pq); err != nil {
		return nil, err
	}
	if w := agekey.ClassicWarning(resp.Recipients); w != "" && pq > 0 {
		resp.Warnings = append(resp.Warnings, w)
	}
	// Plan 47 §7.4: the holders of the recipients; a due attestation is a warning (no recipient is removed).
	if resp.Keys, err = fsm.BackupKeys(ctx, q, networkID, time.Now().UnixMilli()); err != nil {
		return nil, err
	}
	for _, k := range resp.Keys {
		if k.GetDue() {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("the holder %s did not prove the key of the backup "+
				"recipient %s in its period (magrathea consent backup-key attest)", k.GetHolder(), k.GetRecipient()))
		}
	}
	targets, err := fsm.BackupTargets(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	pend, err := fsm.PendingActivations(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	byID := map[string]*apiv1.BackupTargetStatus{}
	var order []string
	for _, t := range targets {
		st := &apiv1.BackupTargetStatus{Target: clean(t.Target), State: t.State, HasSecret: len(t.Target.GetSealedSecret()) > 0}
		byID[t.Target.GetId()] = st
		order = append(order, t.Target.GetId())
	}
	for _, p := range pend {
		if p.ObjectType != "backup_target" {
			resp.RecipientsPendingUntilMs = p.UntilMs
			resp.RecipientsPrevious = splitNonEmpty(string(p.Previous))
			continue
		}
		st := byID[p.ObjectID]
		if st == nil {
			st = &apiv1.BackupTargetStatus{State: "pending"}
			byID[p.ObjectID] = st
			order = append(order, p.ObjectID)
		}
		st.Pending, st.PendingUntilMs, st.PendingChangeSetId = clean(p.Target), p.UntilMs, p.ChangeSetID
	}
	remote := false
	for _, id := range order {
		st := byID[id]
		recs, err := fsm.BackupRecords(ctx, q, networkID, id)
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			info := recordInfo(r)
			switch {
			case r.Kind == fsm.RecordCheck && st.LastCheck == nil:
				st.LastCheck = info
			case r.Kind == fsm.RecordUpload && st.Last == nil:
				st.Last = info
			}
			if r.Kind == fsm.RecordUpload && r.Result == "ok" && st.LastGood == nil {
				st.LastGood = info
			}
		}
		t := st.GetTarget()
		if t == nil {
			t = st.GetPending()
		}
		switch t.GetKind() {
		case fsm.TargetWebDAV:
			remote = true
			st.Warnings = append(st.Warnings, warnWebDAV)
		case fsm.TargetS3:
			remote = true
			if !t.GetObjectLock() {
				st.Warnings = append(st.Warnings, warnNoLock)
			}
		}
		if t.GetKind() != fsm.TargetSpool && t.GetNoCheck() {
			st.Warnings = append(st.Warnings, warnNoCheck)
		}
		resp.Targets = append(resp.Targets, st)
	}
	if remote {
		var owners, plainVoters int
		if err := q.QueryRowContext(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN user_roles r ON r.user_id = u.id
			WHERE u.network_id = ? AND u.state = 'active' AND r.role = 'owner'`, networkID).Scan(&owners); err != nil {
			return nil, err
		}
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_id = ? AND state = 'active'
			AND role = 'voter' AND credentials = 0`, networkID).Scan(&plainVoters); err != nil {
			return nil, err
		}
		if owners < 2 {
			resp.Warnings = append(resp.Warnings, warnOneOwner)
		}
		if plainVoters > 0 {
			resp.Warnings = append(resp.Warnings, warnNoCredNode)
		}
	}
	return resp, nil
}

// clean is a target without its sealed secret.
func clean(t *raftv1.BackupTarget) *raftv1.BackupTarget {
	if t == nil {
		return nil
	}
	c := proto.Clone(t).(*raftv1.BackupTarget)
	c.SealedSecret = nil
	return c
}

func recordInfo(r fsm.BackupRecord) *apiv1.BackupRecordInfo {
	return &apiv1.BackupRecordInfo{Kind: r.Kind, Result: r.Result, Reason: r.Reason, Revision: r.Revision,
		LastIndex: r.LastIndex, TimeMs: r.TimeMs, NodeId: r.NodeID, Object: r.Object, Size: r.Size}
}

func splitNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// RunBackup is admin backup run: an owner with a step-up; the leader makes a backup to each target now.
func (a *adminService) RunBackup(ctx context.Context, _ *connect.Request[apiv1.RunBackupRequest]) (*connect.Response[apiv1.RunBackupResponse], error) {
	s := a.s
	if _, err := requireSession(ctx, true, s.cfg.Now()); err != nil {
		return nil, err
	}
	user, err := s.caller(ctx, []string{"owner"})
	if err != nil {
		return nil, err
	}
	if err := s.RequestBackup(ctx, user); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	s.audit(ctx, user, auditBackupRun, "", nil)
	return connect.NewResponse(&apiv1.RunBackupResponse{}), nil
}
