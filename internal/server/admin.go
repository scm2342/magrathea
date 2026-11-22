package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// Roles that can read the administration data, and roles that can make join descriptors (plans/11, plans/13).
var (
	readRoles  = []string{"owner", "admin", "approver", "viewer"}
	adminRoles = []string{"owner", "admin"}
)

// caller returns the user of the calling device and its roles. The device must be active and belong to a user
// that is not disabled. (Sessions with password and TOTP come in step 8; the FSM checks the signatures of all
// changes in any case, plans/16.)
func (s *Server) caller(ctx context.Context, need []string) (string, error) {
	d := deviceFrom(ctx)
	var user sql.NullString
	var state string
	err := s.cfg.State.QueryRowContext(ctx, `SELECT d.owner_user_id, coalesce(u.state, '') FROM devices d
		LEFT JOIN users u ON u.id = d.owner_user_id WHERE d.id = ? AND d.state = 'active'`, d.id).Scan(&user, &state)
	if errors.Is(err, sql.ErrNoRows) || !user.Valid || state == "disabled" {
		return "", connect.NewError(connect.CodePermissionDenied, errors.New("only an active device of a user"))
	}
	if err != nil {
		return "", err
	}
	roles, err := column(ctx, s.cfg.State, `SELECT role FROM user_roles WHERE user_id = ?`, user.String)
	if err != nil {
		return "", err
	}
	for _, r := range roles {
		for _, n := range need {
			if r == n {
				return user.String, nil
			}
		}
	}
	return "", connect.NewError(connect.CodePermissionDenied, errors.New("the user has no role for this"))
}

type adminService struct{ s *Server }

func (a *adminService) ListDevices(ctx context.Context, req *connect.Request[apiv1.ListDevicesRequest]) (*connect.Response[apiv1.ListDevicesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	ids, err := column(ctx, s.cfg.State, `SELECT id FROM devices ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListDevicesResponse{}
	for _, id := range ids {
		d, err := loadDevice(ctx, s.cfg.State, id)
		if err != nil {
			return nil, err
		}
		st := stateOf[d.state]
		if req.Msg.GetState() != apiv1.DeviceState_DEVICE_STATE_UNSPECIFIED && req.Msg.GetState() != st {
			continue
		}
		owner := d.ownerLogin
		if owner == "" {
			owner = "profile:" + d.profile
		}
		var signing []byte
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT signing_pubkey FROM devices WHERE id = ?`, id).Scan(&signing); err != nil {
			return nil, err
		}
		dev := &apiv1.Device{Id: d.id, Name: d.name, Owner: owner, State: st, Ip4: d.ip4.String(), Ip6: d.ip6.String(),
			VerificationCode: VerificationCode(d.nebulaPub, signing)}
		if d.state == "active" {
			dev.Groups = d.groups
		}
		resp.Devices = append(resp.Devices, dev)
	}
	return connect.NewResponse(resp), nil
}

func (a *adminService) ListUsers(ctx context.Context, _ *connect.Request[apiv1.ListUsersRequest]) (*connect.Response[apiv1.ListUsersResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, login, display_name, state FROM users ORDER BY login`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListUsersResponse{}
	for rows.Next() {
		u := &apiv1.User{}
		if err := rows.Scan(&u.Id, &u.Login, &u.DisplayName, &u.State); err != nil {
			return nil, err
		}
		resp.Users = append(resp.Users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, u := range resp.Users {
		if u.Roles, err = column(ctx, s.cfg.State, `SELECT role FROM user_roles WHERE user_id = ? ORDER BY role`, u.Id); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(resp), nil
}

func (a *adminService) ListGroups(ctx context.Context, _ *connect.Request[apiv1.ListGroupsRequest]) (*connect.Response[apiv1.ListGroupsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT g.id, g.name, g.description,
			(SELECT count(*) FROM user_groups WHERE group_id = g.id) + (SELECT count(*) FROM device_groups WHERE group_id = g.id)
		FROM groups g WHERE g.deleted_ms IS NULL ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListGroupsResponse{}
	for rows.Next() {
		g := &apiv1.Group{}
		if err := rows.Scan(&g.Id, &g.Name, &g.Description, &g.MemberCount); err != nil {
			return nil, err
		}
		resp.Groups = append(resp.Groups, g)
	}
	return connect.NewResponse(resp), rows.Err()
}

func (a *adminService) ListProfiles(ctx context.Context, _ *connect.Request[apiv1.ListProfilesRequest]) (*connect.Response[apiv1.ListProfilesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, name, outage_budget_ms, bootstrap_lifetime_ms, approval_mode
		FROM profiles WHERE deleted_ms IS NULL ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListProfilesResponse{}
	for rows.Next() {
		p := &apiv1.Profile{}
		if err := rows.Scan(&p.Id, &p.Name, &p.OutageBudgetMs, &p.BootstrapLifetimeMs, &p.ApprovalMode); err != nil {
			return nil, err
		}
		resp.Profiles = append(resp.Profiles, p)
	}
	return connect.NewResponse(resp), rows.Err()
}

func (a *adminService) GetPolicy(ctx context.Context, req *connect.Request[apiv1.GetPolicyRequest]) (*connect.Response[apiv1.GetPolicyResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	if req.Msg.GetRevision() != 0 {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("only the current policy in this version"))
	}
	resp := &apiv1.GetPolicyResponse{}
	err := s.cfg.State.QueryRowContext(ctx, `SELECT text, revision FROM policies`).Scan(&resp.Text, &resp.Revision)
	return connect.NewResponse(resp), err
}

func (a *adminService) ListAuditEvents(context.Context, *connect.Request[apiv1.ListAuditEventsRequest]) (*connect.Response[apiv1.ListAuditEventsResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not available in this version"))
}

func (a *adminService) GetClusterStatus(context.Context, *connect.Request[apiv1.GetClusterStatusRequest]) (*connect.Response[apiv1.GetClusterStatusResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not available in this version"))
}

// MakeJoinDescriptor signs a join descriptor for a token of the state (plans/03): the token must exist, not be
// revoked or expired, and have uses left. The descriptor expires with the token.
func (a *adminService) MakeJoinDescriptor(ctx context.Context, req *connect.Request[apiv1.MakeJoinDescriptorRequest]) (*connect.Response[apiv1.MakeJoinDescriptorResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, adminRoles); err != nil {
		return nil, err
	}
	h := sha256.Sum256([]byte(req.Msg.GetToken()))
	var expires, maxUses, uses int64
	var revoked sql.NullInt64
	err := s.cfg.State.QueryRowContext(ctx, `SELECT expires_ms, max_uses, uses, revoked_ms FROM tokens WHERE hash = ?`, h[:]).
		Scan(&expires, &maxUses, &uses, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no token with this value"))
	}
	if err != nil {
		return nil, err
	}
	if revoked.Valid || expires <= s.cfg.Now().UnixMilli() || (maxUses != 0 && uses >= maxUses) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the token is revoked, expired or used"))
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var fp []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fp); err != nil {
		return nil, err
	}
	pin, err := tlspin.Pin(s.cfg.NodeKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	sd, err := joindesc.Make(joindesc.Params{NetworkName: n.name, Fingerprint: fp, Endpoints: s.cfg.APIEndpoints,
		Pins: [][]byte{pin}, Token: req.Msg.GetToken(), Expires: time.UnixMilli(expires), IssuerNodeID: s.cfg.NodeID},
		s.signer, s.cfg.NodeCert)
	if err != nil {
		return nil, err
	}
	text, err := joindesc.EncodeText(sd)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.MakeJoinDescriptorResponse{Text: text}), nil
}

type changeService struct{ s *Server }

// PreviewChangeSet returns the current revision: the base of a new change set. The effects come with the review
// (Phase 2, plans/11).
func (c *changeService) PreviewChangeSet(ctx context.Context, _ *connect.Request[apiv1.PreviewChangeSetRequest]) (*connect.Response[apiv1.PreviewChangeSetResponse], error) {
	s := c.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	var rev uint64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT max(number) FROM revisions`).Scan(&rev); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.PreviewChangeSetResponse{BaseRevision: rev, Effects: &apiv1.Effects{}}), nil
}

// SubmitChangeSet applies a signed change set with its approvals through Raft (ApplyChangeSet). The FSM checks
// all signatures, the rebase rule and the roles (plans/15, plans/16); a rejection is FailedPrecondition with the
// reason. Phase 1 has only self-approval (plans/05).
func (c *changeService) SubmitChangeSet(ctx context.Context, req *connect.Request[apiv1.SubmitChangeSetRequest]) (*connect.Response[apiv1.SubmitChangeSetResponse], error) {
	s := c.s
	// Any user with an active device can submit; a user without a role only changes of the own devices
	// (plans/11). The FSM checks the roles and the signatures.
	user, err := s.ownerOfCaller(ctx)
	if err != nil {
		return nil, err
	}
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(req.Msg.GetChangeSet().GetBody(), cs); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed change set"))
	}
	if cs.GetAuthorUserId() != user {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the author is not the user of this device"))
	}
	payload, err := proto.Marshal(&raftv1.ApplyChangeSet{ChangeSet: req.Msg.GetChangeSet(), Approvals: req.Msg.GetApprovals(),
		TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPLY_CHANGE_SET,
		Payload: payload, Signer: user})
	if err != nil {
		return nil, err
	}
	if err := s.apply(ctx, entry); err != nil {
		return nil, err
	}
	var rev uint64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT number FROM revisions WHERE change_set_id = ?`, cs.GetId()).Scan(&rev); err != nil {
		return nil, err
	}
	s.log.Info("change set applied", "change_set", cs.GetId(), "author", user, "revision", rev)
	return connect.NewResponse(&apiv1.SubmitChangeSetResponse{ChangeSetId: cs.GetId(),
		State: apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED, Revision: rev}), nil
}

func (s *Server) ownerOfCaller(ctx context.Context) (string, error) {
	var user sql.NullString
	err := s.cfg.State.QueryRowContext(ctx, `SELECT owner_user_id FROM devices WHERE id = ? AND state = 'active'`,
		deviceFrom(ctx).id).Scan(&user)
	if err != nil || !user.Valid {
		return "", connect.NewError(connect.CodePermissionDenied, errors.New("only an active device of a user"))
	}
	return user.String, nil
}

func (c *changeService) ApproveChangeSet(context.Context, *connect.Request[apiv1.ApproveChangeSetRequest]) (*connect.Response[apiv1.ApproveChangeSetResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not available in this version (Phase 1: self-approval at submit)"))
}

func (c *changeService) GetChangeSet(context.Context, *connect.Request[apiv1.GetChangeSetRequest]) (*connect.Response[apiv1.GetChangeSetResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not available in this version"))
}

func (c *changeService) ListChangeSets(context.Context, *connect.Request[apiv1.ListChangeSetsRequest]) (*connect.Response[apiv1.ListChangeSetsResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not available in this version"))
}
