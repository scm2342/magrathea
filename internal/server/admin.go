package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/hostnet"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// Roles that can read the administration data, and roles that can make join descriptors (plans/11, plans/13).
var (
	readRoles  = []string{"owner", "admin", "approver", "viewer"}
	adminRoles = []string{"owner", "admin"}
	// presenceRoles see which devices of the network are connected (question 206).
	presenceRoles = []string{"owner", "admin", "viewer"}
)

// caller returns the user of the session of the request, if the user has one of the roles. Administration needs a
// session (password and TOTP, plans/13) on top of the device signature; the FSM checks the signatures of all
// changes in any case (plans/16).
func (s *Server) caller(ctx context.Context, need []string) (string, error) {
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return "", err
	}
	roles, err := column(ctx, s.cfg.State, `SELECT role FROM acting_roles WHERE user_id = ?`, sess.GetUserId())
	if err != nil {
		return "", err
	}
	for _, r := range roles {
		for _, n := range need {
			if r == n {
				return sess.GetUserId(), nil
			}
		}
	}
	return "", connect.NewError(connect.CodePermissionDenied, errors.New("the user has no role for this"))
}

type adminService struct{ s *Server }

func (a *adminService) ListDevices(ctx context.Context, req *connect.Request[apiv1.ListDevicesRequest]) (*connect.Response[apiv1.ListDevicesResponse], error) {
	s := a.s
	// A user without a read role sees only the own devices (release 0.19, question 206); the presence of all devices
	// is for the owners, admins and viewers, the presence of the own devices for each user.
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	roles, err := column(ctx, s.cfg.State, `SELECT role FROM acting_roles WHERE user_id = ?`, sess.GetUserId())
	if err != nil {
		return nil, err
	}
	full := slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(readRoles, r) })
	presenceAll := slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(presenceRoles, r) })
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	presenceOn, err := fsm.PresenceOn(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	restrictions, err := statemodel.Restrictions(ctx, s.cfg.State, n.id) // plan 79 §4.10 (nil before the gate)
	if err != nil {
		return nil, err
	}
	// Devices that wait for an approval first (plans/19, question 80), then by name. The filter of the state comes
	// before loadDevice (release 0.33.2): a device that the filter does not show is not loaded.
	filter, args := "", []any{}
	if want := req.Msg.GetState(); want != apiv1.DeviceState_DEVICE_STATE_UNSPECIFIED {
		filter = ` WHERE state IN ('')`
		for name, st := range stateOf {
			if st == want {
				filter = ` WHERE state = ?`
				args = append(args, name)
			}
		}
	}
	ids, err := column(ctx, s.cfg.State, `SELECT id FROM devices`+filter+`
		ORDER BY CASE state WHEN 'pending' THEN 0 WHEN 'quarantined' THEN 1 ELSE 2 END, name, id`, args...)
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
		own := d.ownerUser != "" && d.ownerUser == sess.GetUserId()
		if !full && !own {
			continue
		}
		owner := d.ownerLogin
		switch {
		case d.ownerRemoved != "":
			owner = d.ownerRemoved + " (removed)" // the login of a removed user is its ID (release 0.33.2)
		case owner == "":
			owner = "profile:" + d.profile
		}
		var signing []byte
		var unconfirmed bool
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT signing_pubkey, oidc_unconfirmed FROM devices WHERE id = ?`, id).
			Scan(&signing, &unconfirmed); err != nil {
			return nil, err
		}
		dev := &apiv1.Device{Id: d.id, Name: d.name, Owner: owner, State: st, Ip4: d.ip4.String(), Ip6: d.ip6.String(),
			VerificationCode: a.s.verificationCode(ctx, d.nebulaPub, signing), OidcUnconfirmed: unconfirmed}
		if d.state == "active" {
			dev.Groups = d.groups
		}
		// A proxy of a Kubernetes Service (release 0.47, plan 56): the kind service.
		var pub string
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT c.name, p.namespace || '/' || p.service, p.id FROM k8s_proxies x
			JOIN k8s_publications p ON p.id = x.publication_id JOIN k8s_clusters c ON c.id = p.cluster_id
			WHERE x.device_id = ?`, id).Scan(&dev.K8SCluster, &dev.K8SService, &pub); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		// Plan 73: an instance of a workload class.
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT c.name, i.keys FROM workload_instances i
			JOIN workload_classes c ON c.id = i.class_id WHERE i.device_id = ?`, id).Scan(&dev.WorkloadClass,
			&dev.WorkloadKeys); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if pub != "" { // plan 66 §4: the effective identity of the caller
			snap, err := s.config(ctx)
			if err != nil {
				return nil, err
			}
			dev.K8SIdentity, dev.K8SIdentityWaits = snap.k8sIdentityOf(pub)
		}
		// The end of the newest operational certificate, from the replicated issue log (a new certificate is there
		// after the next batch of its node, some seconds later).
		var notAfter sql.NullInt64
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT max(not_after_ms) FROM issued_certs WHERE device_id = ?
			AND kind = 'operational'`, id).Scan(&notAfter); err != nil {
			return nil, err
		}
		dev.OperationalNotAfterMs = notAfter.Int64
		var until sql.NullInt64 // auto-restricted (release 0.17)
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT restricted_until_ms FROM devices WHERE id = ?`, id).Scan(&until); err != nil {
			return nil, err
		}
		dev.RestrictedUntilMs = until.Int64
		if err := a.s.deviceIdle(ctx, dev); err != nil { // release 0.28 (plan 35)
			return nil, err
		}
		if dev.DeviceGroups, err = column(ctx, s.cfg.State, `SELECT g.name FROM device_groups dg JOIN groups g ON g.id = dg.group_id
			WHERE dg.device_id = ? AND g.deleted_ms IS NULL ORDER BY g.name`, id); err != nil {
			return nil, err
		}
		var custom sql.NullBool
		var reported sql.NullInt64
		var posture []byte
		var features sql.NullString
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT custom_settings, reported_ms, posture, features FROM device_postures
			WHERE device_id = ?`, id).Scan(&custom, &reported, &posture, &features); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		// Plan 79 §4.10, §7: the causes of the restriction; an agent without device/restriction-causes shows only
		// "restricted" to its user.
		dev.Restrictions = restrictions[id]
		dev.RestrictionNotShown = statemodel.Restricted(dev.Restrictions) &&
			!slices.Contains(strings.Split(features.String, "\n"), devfeature.RestrictionCauses)
		dev.CustomSettings, dev.PostureReportedMs = custom.Bool, reported.Int64
		if ps := (&apiv1.Posture{}); len(posture) > 0 && proto.Unmarshal(posture, ps) == nil {
			dev.AgentVersion = validAgentVersion(ps.GetAgentVersion())    // release 0.19 (plan 33); S-383
			dev.KeyProtection = knownKeyProtection(ps.GetKeyProtection()) // ADR-0062; S-383
			dev.DisconnectedMs = ps.GetDisconnectedMs()                   // ADR-0066
			dev.AndroidVpn = ps.GetAndroidVpn()                           // release 0.35 (plan 28)
			if hf := ps.GetHostFirewall(); hf != nil {                    // release 0.41 (plan 54): only the known values
				if mode, warnings, ok := gateway.Known(hf.GetMode(), hf.GetWarnings()); ok {
					dev.HostFirewall = &apiv1.HostFirewall{Mode: mode, Warnings: warnings}
				}
			}
			dev.RouteOverlaps = hostnet.KnownOverlaps(ps.GetRouteOverlaps()) // release 0.52 (questions 534, 535)
		}
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT lifetime_ms FROM unmanaged_devices WHERE device_id = ?`, id).
			Scan(&dev.UnmanagedLifetimeMs); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if presenceOn && (presenceAll || own) && d.state != "revoked" { // a revoked device is not connected
			if dev.LastSeenMs, dev.SeenVia, err = s.presenceOf(ctx, id); err != nil {
				return nil, err
			}
			if err := s.cfg.State.QueryRowContext(ctx, `SELECT coalesce(max(report_ms), 0) FROM device_presence
				WHERE device_id = ?`, id).Scan(&dev.LastReportMs); err != nil {
				return nil, err
			}
		}
		resp.Devices = append(resp.Devices, dev)
	}
	// The server nodes (plan 26): hosts of the network for the views, after the devices.
	if full && req.Msg.GetIncludeNodes() && (req.Msg.GetState() == apiv1.DeviceState_DEVICE_STATE_UNSPECIFIED ||
		req.Msg.GetState() == apiv1.DeviceState_DEVICE_STATE_ACTIVE) {
		rows, err := s.cfg.State.QueryContext(ctx, `SELECT n.id, n.name, n.ip4, n.ip6, (SELECT max(c.not_after_ms)
			FROM issued_certs c WHERE c.node_id = n.id AND c.device_id IS NULL AND c.kind = 'operational')
			FROM nodes n WHERE n.state = 'active' ORDER BY n.name`)
		if err != nil {
			return nil, err
		}
		var nodes []*apiv1.Device
		for rows.Next() {
			d := &apiv1.Device{State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, Owner: "server node", ServerNode: true}
			var notAfter sql.NullInt64
			if err := rows.Scan(&d.Id, &d.Name, &d.Ip4, &d.Ip6, &notAfter); err != nil {
				rows.Close()
				return nil, err
			}
			d.OperationalNotAfterMs = notAfter.Int64
			nodes = append(nodes, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, d := range nodes {
			if d.Groups, err = statemodel.NodeGroups(ctx, s.cfg.State, d.GetId()); err != nil {
				return nil, err
			}
		}
		resp.Devices = append(resp.Devices, nodes...)
	}
	return connect.NewResponse(resp), nil
}

func (a *adminService) ListUsers(ctx context.Context, req *connect.Request[apiv1.ListUsersRequest]) (*connect.Response[apiv1.ListUsersResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	// A removed user (question 176) is a tombstone: only with include_removed, with its old login.
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT u.id, coalesce(u.removed_login, u.login), u.display_name, u.state,
		coalesce(u.deleted_ms, 0), coalesce(i.name, ''), coalesce(u.idp_key, ''), coalesce(p.account_at_ms, 0),
		coalesce(p.seen_at_ms, 0), coalesce(p.lapse_reason, ''), p.refresh_token IS NOT NULL,
		coalesce(u.idle_ms, -1), coalesce(u.confirm_ms, -1)
		FROM users u LEFT JOIN idps i ON i.id = u.idp_id LEFT JOIN idp_proofs p ON p.user_id = u.id
		WHERE u.deleted_ms IS NULL OR ? ORDER BY 2, u.id`,
		req.Msg.GetIncludeRemoved())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListUsersResponse{}
	for rows.Next() {
		u := &apiv1.User{}
		if err := rows.Scan(&u.Id, &u.Login, &u.DisplayName, &u.State, &u.RemovedMs, &u.Idp, &u.IdpKey,
			&u.IdpAccountAtMs, &u.IdpSeenAtMs, &u.IdpLapse, &u.IdpRefresh, &u.IdleMs, &u.ConfirmMs); err != nil {
			return nil, err
		}
		resp.Users = append(resp.Users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	waits, err := fsm.DeviceLimitWaits(ctx, s.cfg.State)
	if err != nil {
		return nil, err
	}
	for _, u := range resp.Users {
		if u.Roles, err = column(ctx, s.cfg.State, `SELECT role FROM user_roles WHERE user_id = ? ORDER BY role`, u.Id); err != nil {
			return nil, err
		}
		states, err := s.cfg.State.QueryContext(ctx, `SELECT role, state FROM role_states WHERE user_id = ?`, u.Id)
		if err != nil {
			return nil, err
		}
		for states.Next() {
			var role, state string
			if err := states.Scan(&role, &state); err != nil {
				states.Close()
				return nil, err
			}
			if u.RoleStates == nil {
				u.RoleStates = map[string]string{}
			}
			u.RoleStates[role] = state
		}
		states.Close()
		if u.RemovedMs == 0 {
			if err := userLimits(ctx, s.cfg.State, u); err != nil {
				return nil, err
			}
			d, err := fsm.ReadUserDevices(ctx, s.cfg.State, u.Id)
			if err != nil {
				return nil, err
			}
			u.DeviceCount, u.DeviceLimit, u.OwnDeviceLimit, u.DeviceLimitWaits = d.Count, d.Limit, d.Own, waits
		}
	}
	return connect.NewResponse(resp), nil
}

// userLimits sets the effective limits of the user devices of u (plan 68 §5, USE-14): the user, the groups, the
// network.
func userLimits(ctx context.Context, q statemodel.Querier, u *apiv1.User) error {
	d, err := statemodel.UserDeviceIdle(ctx, q, u.GetId())
	if err != nil || d == nil {
		return err
	}
	u.EffectiveIdleMs, u.EffectiveIdleLayer = d.Idle.Milliseconds(), d.IdleLayer
	u.EffectiveConfirmMs, u.EffectiveConfirmLayer = d.Confirm.Milliseconds(), d.ConfirmLayer
	if strings.HasPrefix(d.ConfirmLayer, "group:") {
		_, confirm, err := statemodel.UserGroupLimits(ctx, q, u.GetId())
		if err != nil {
			return err
		}
		u.ConfirmGroups = uint32(confirm.Count)
	}
	return nil
}

func (a *adminService) ListGroups(ctx context.Context, _ *connect.Request[apiv1.ListGroupsRequest]) (*connect.Response[apiv1.ListGroupsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT g.id, g.name, g.description,
			(SELECT count(*) FROM user_groups WHERE group_id = g.id) + (SELECT count(*) FROM device_groups WHERE group_id = g.id)
			+ (SELECT count(*) FROM node_groups WHERE group_id = g.id), coalesce(i.name, ''), coalesce(g.idp_value, ''),
			g.idp_approve, coalesce(g.idle_ms, -1), coalesce(g.confirm_ms, -1)
		FROM groups g LEFT JOIN idps i ON i.id = g.idp_id WHERE g.deleted_ms IS NULL ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListGroupsResponse{}
	for rows.Next() {
		g := &apiv1.Group{}
		if err := rows.Scan(&g.Id, &g.Name, &g.Description, &g.MemberCount, &g.Idp, &g.IdpValue, &g.IdpApprove,
			&g.IdleMs, &g.ConfirmMs); err != nil {
			return nil, err
		}
		resp.Groups = append(resp.Groups, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// The members (plan 26: the groups of users).
	for _, g := range resp.Groups {
		if g.Users, err = column(ctx, s.cfg.State, `SELECT u.login FROM user_groups ug JOIN users u ON u.id = ug.user_id
			WHERE ug.group_id = ? ORDER BY u.login`, g.GetId()); err != nil {
			return nil, err
		}
		if g.Devices, err = column(ctx, s.cfg.State, `SELECT d.name FROM device_groups dg JOIN devices d ON d.id = dg.device_id
			WHERE dg.group_id = ? AND d.state <> 'revoked' ORDER BY d.name`, g.GetId()); err != nil {
			return nil, err
		}
		if g.Nodes, err = column(ctx, s.cfg.State, `SELECT n.name FROM node_groups ng JOIN nodes n ON n.id = ng.node_id
			WHERE ng.group_id = ? AND n.state = 'active' ORDER BY n.name`, g.GetId()); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(resp), nil
}

func (a *adminService) ListProfiles(ctx context.Context, _ *connect.Request[apiv1.ListProfilesRequest]) (*connect.Response[apiv1.ListProfilesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT p.id, p.name, p.outage_budget_ms, p.bootstrap_lifetime_ms,
			p.approval_mode, p.strict_outbound, p.key_rotation_ms, p.debug_permitted, coalesce(p.idle_ms, -1),
			coalesce(p.confirm_ms, -1), coalesce((SELECT group_concat(name, char(10)) FROM
				(SELECT g.name FROM profile_groups pg JOIN groups g ON g.id = pg.group_id WHERE pg.profile_id = p.id
				ORDER BY g.name)), '')
		FROM profiles p WHERE p.deleted_ms IS NULL ORDER BY p.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListProfilesResponse{}
	for rows.Next() {
		p := &apiv1.Profile{}
		var groups string
		if err := rows.Scan(&p.Id, &p.Name, &p.OutageBudgetMs, &p.BootstrapLifetimeMs, &p.ApprovalMode, &p.StrictOutbound,
			&p.KeyRotationMs, &p.DebugPermitted, &p.IdleMs, &p.ConfirmMs, &groups); err != nil {
			return nil, err
		}
		if groups != "" {
			p.Groups = strings.Split(groups, "\n")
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

func (a *adminService) GetClusterStatus(context.Context, *connect.Request[apiv1.GetClusterStatusRequest]) (*connect.Response[apiv1.GetClusterStatusResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not available in this version"))
}

// MakeJoinDescriptor signs a join descriptor for a token of the state (plans/03): the token must exist, not be
// revoked or expired, and have uses left. The descriptor expires with the token.
func (a *adminService) MakeJoinDescriptor(ctx context.Context, req *connect.Request[apiv1.MakeJoinDescriptorRequest]) (*connect.Response[apiv1.MakeJoinDescriptorResponse], error) {
	s := a.s
	// Owners and admins get the descriptor of each token; other users only of their own tokens ("add device",
	// question 85).
	user, err := s.caller(ctx, adminRoles)
	isAdmin := err == nil
	if !isAdmin {
		sess, serr := requireSession(ctx, false, s.cfg.Now())
		if serr != nil {
			return nil, serr
		}
		user = sess.GetUserId()
	}
	if req.Msg.GetIdp() != "" { // release 0.21: a descriptor without a token for an IdP (plan 32 §3)
		if !isAdmin {
			return nil, err
		}
		return s.idpDescriptor(ctx, user, req.Msg)
	}
	if req.Msg.GetWorkloadClass() != "" { // release 0.58 (plan 73 §14): the descriptor of a ServiceAccount class
		if !isAdmin {
			return nil, err
		}
		return s.workloadDescriptor(ctx, user, req.Msg)
	}
	// A client of 0.14 sends only the hash (F21); an older client the value.
	h := sha256.Sum256([]byte(req.Msg.GetToken()))
	if th := req.Msg.GetTokenHash(); len(th) > 0 {
		if len(th) != 32 || req.Msg.GetToken() != "" {
			return nil, invalid("token_hash: 32 bytes, without the token")
		}
		copy(h[:], th)
	}
	var expires, maxUses, uses int64
	var revoked sql.NullInt64
	var tokenID, createdBy string
	err = s.cfg.State.QueryRowContext(ctx, `SELECT id, expires_ms, max_uses, uses, revoked_ms, created_by FROM tokens
		WHERE hash = ?`, h[:]).Scan(&tokenID, &expires, &maxUses, &uses, &revoked, &createdBy)
	workload := false
	if errors.Is(err, sql.ErrNoRows) && isAdmin { // release 0.58 (plan 73 §12): a token of a workload class
		err = s.cfg.State.QueryRowContext(ctx, `SELECT id, expires_ms, max_uses, uses, revoked_ms, created_by
			FROM workload_tokens WHERE hash = ?`, h[:]).Scan(&tokenID, &expires, &maxUses, &uses, &revoked, &createdBy)
		workload = err == nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no token with this value"))
	}
	if err != nil {
		return nil, err
	}
	if !isAdmin && createdBy != user {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the token of another user"))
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
	pin, err := tlspin.Pin(ed25519.PublicKey(s.signer.Public().Key))
	if err != nil {
		return nil, err
	}
	eps, pins := s.apiEndpoints(ctx), [][]byte{pin}
	if workload { // S-630: the join text of a class token names all nodes (the join text of a device stays short)
		if cur, err := s.CurrentManifest(ctx); err == nil {
			eps, pins = joinNodes(cur, s.cfg.NodeID, eps, pin)
		}
	}
	sd, err := joindesc.Make(joindesc.Params{NetworkName: n.name, Fingerprint: fp, Endpoints: eps,
		Pins: pins, Token: req.Msg.GetToken(), TokenHash: h[:], Expires: time.UnixMilli(expires), IssuerNodeID: s.cfg.NodeID},
		s.signer, s.cfg.NodeCert)
	if err != nil {
		return nil, err
	}
	text, err := joindesc.EncodeText(sd)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, user, auditJoinDescriptor, tokenID, nil)
	resp := &apiv1.MakeJoinDescriptorResponse{Text: text}
	if holder, err := fsm.LeaseHolder(ctx, s.cfg.State, h[:]); err != nil {
		return nil, err
	} else if holder != "" {
		resp.WaitsForNode = holder
		_ = s.cfg.State.QueryRowContext(ctx, `SELECT name FROM nodes WHERE id = ?`, holder).Scan(&resp.WaitsForNode)
	}
	return connect.NewResponse(resp), nil
}

type changeService struct{ s *Server }

// PreviewChangeSet returns the current revision: the base of a new change set. The effects come with the review
// (Phase 2, plans/11).
func (c *changeService) PreviewChangeSet(ctx context.Context, req *connect.Request[apiv1.PreviewChangeSetRequest]) (*connect.Response[apiv1.PreviewChangeSetResponse], error) {
	s := c.s
	// Each user with a session can preview the own change sets; the FSM checks the roles (plans/19).
	user, err := s.ownerOfCaller(ctx)
	if err != nil {
		return nil, err
	}
	if len(req.Msg.GetOperations()) == 0 {
		var rev uint64
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT max(number) FROM revisions`).Scan(&rev); err != nil {
			return nil, err
		}
		return connect.NewResponse(&apiv1.PreviewChangeSetResponse{BaseRevision: rev, Effects: &apiv1.Effects{}}), nil
	}
	if err := s.changeDevice(ctx, user); err != nil {
		return nil, err
	}
	rv, err := s.preview(ctx, user, req.Msg.GetOperations(), s.cfg.Now().UnixMilli())
	var pe *fsm.PreviewError
	if errors.As(err, &pe) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New(pe.Reason))
	}
	if err != nil {
		return nil, err
	}
	eff := apiEffects(ctx, s.cfg.State, rv)
	return connect.NewResponse(&apiv1.PreviewChangeSetResponse{BaseRevision: rv.BaseRevision, Effects: eff}), nil
}

// apiEffects is the review of plans/19 for the API: the hash that approvals sign, the risk class, the
// reachability diff, and the names of the hosts with a new configuration or a new certificate.
func apiEffects(ctx context.Context, q querier, rv *fsm.Review) *apiv1.Effects {
	h := rv.Effects.Hash()
	names := func(ids []string) []string {
		var out []string
		for _, id := range ids {
			var name string
			if q.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ? UNION ALL SELECT name FROM nodes WHERE id = ?`,
				id, id).Scan(&name) != nil {
				name = id
			}
			out = append(out, name)
		}
		return out
	}
	return &apiv1.Effects{EffectsHash: h[:], RiskClass: apiv1.RiskClass(rv.Risk), ReachabilityDiff: rv.Effects.Summary(),
		ChangedHosts: names(rv.Effects.Hosts), NewCertificates: names(rv.Effects.Certs), Warnings: rv.Warnings,
		SecondOwner: rv.SecondOwner, Needs: rv.Needs, Requirement: rv.Requirement, Guard: rv.Guard}
}

// SubmitChangeSet applies a signed change set with its approvals through Raft (ApplyChangeSet). The FSM checks
// all signatures, the rebase rule and the roles (plans/15, plans/16); a rejection is FailedPrecondition with the
// reason. Phase 1 has only self-approval (plans/05).
func (c *changeService) SubmitChangeSet(ctx context.Context, req *connect.Request[apiv1.SubmitChangeSetRequest]) (*connect.Response[apiv1.SubmitChangeSetResponse], error) {
	s := c.s
	// Any user with a session can submit; a user without a role only changes of the own devices (plans/11). The
	// FSM checks the roles and the signatures.
	user, err := s.ownerOfCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.changeLimit(user); err != nil {
		return nil, err
	}
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(req.Msg.GetChangeSet().GetBody(), cs); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed change set"))
	}
	if cs.GetAuthorUserId() != user {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the author is not the user of this device"))
	}
	if err := s.changeDevice(ctx, user); err != nil {
		return nil, err
	}
	if err := checkIdentityRules(cs.GetOperations()); err != nil {
		return nil, err
	}
	// ProposeChangeSet (plans/19): applied at once when the approvals are sufficient for the risk class, else
	// proposed for more approvals. Version 2 (plans/22): also without approvals (an MCP proposal), with the origin.
	identity, _ := s.k8sIdentityFields(ctx) // plan 66 §4: the audit event of a change of the permission
	payload, err := proto.Marshal(&raftv1.ProposeChangeSet{ChangeSet: req.Msg.GetChangeSet(), Approvals: req.Msg.GetApprovals(),
		TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 2, Type: raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET,
		Payload: payload, Signer: user})
	if err != nil {
		return nil, err
	}
	if err := s.apply(ctx, entry); err != nil {
		// A client that did not get the answer submits the same change set again (found by the chaos VM test, plan
		// 30 M-04): the state has it already, with the same signed body. Then the answer is its state, not the refusal.
		if connect.CodeOf(err) == connect.CodeFailedPrecondition {
			h := sha256.Sum256(req.Msg.GetChangeSet().GetBody())
			var known int
			if qerr := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM change_sets WHERE id = ? AND hash = ?`, cs.GetId(),
				h[:]).Scan(&known); qerr == nil && known > 0 {
				state, rev, serr := s.changeSetState(ctx, cs.GetId())
				if serr != nil {
					return nil, serr
				}
				s.log.Info("change set submitted again: its state", "change_set", cs.GetId(), "state", state)
				return connect.NewResponse(&apiv1.SubmitChangeSetResponse{ChangeSetId: cs.GetId(), State: state, Revision: rev}), nil
			}
			s.audit(ctx, user, auditChangeRejected, cs.GetId(), map[string]any{"device": deviceFrom(ctx).id, "reason": errText(err)})
		}
		return nil, err
	}
	state, rev, err := s.changeSetState(ctx, cs.GetId())
	if err != nil {
		return nil, err
	}
	if state == apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING {
		s.log.Info("change set approved; its manifest waits for the voters", "change_set", cs.GetId(), "author", user)
		s.audit(ctx, user, auditChangeProposed, cs.GetId(), map[string]any{"device": deviceFrom(ctx).id,
			"operations": len(cs.GetOperations()), "waits_for": "manifest signatures"})
	} else if state == apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		s.log.Info("change set proposed", "change_set", cs.GetId(), "author", user, "origin", cs.GetOrigin())
		details := map[string]any{"device": deviceFrom(ctx).id, "operations": len(cs.GetOperations())}
		if cs.GetOrigin() != "" {
			details["origin"] = cs.GetOrigin() // not verified (plans/22)
		}
		s.audit(ctx, user, auditChangeProposed, cs.GetId(), details)
	} else {
		s.log.Info("change set applied", "change_set", cs.GetId(), "author", user, "revision", rev)
		s.audit(ctx, user, auditChangeApplied, cs.GetId(), map[string]any{"device": deviceFrom(ctx).id, "revision": rev,
			"operations": len(cs.GetOperations())})
		s.auditK8sIdentity(ctx, user, cs.GetId(), identity)
	}
	return connect.NewResponse(&apiv1.SubmitChangeSetResponse{ChangeSetId: cs.GetId(), State: state, Revision: rev}), nil
}

// changeSetState returns the state of a change set for the API (plans/19): a proposed change set on an older
// base revision is a conflict, and an expired one is expired. With the revision when it is applied.
func (s *Server) changeSetState(ctx context.Context, id string) (apiv1.ChangeSetState, uint64, error) {
	var state string
	var base uint64
	var expires int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT state, base_revision, expires_ms FROM change_sets WHERE id = ?`, id).
		Scan(&state, &base, &expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, connect.NewError(connect.CodeNotFound, errors.New("no change set "+id))
		}
		return 0, 0, err
	}
	switch state {
	case "applied":
		var rev uint64
		err := s.cfg.State.QueryRowContext(ctx, `SELECT number FROM revisions WHERE change_set_id = ?`, id).Scan(&rev)
		return apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED, rev, err
	case "rejected":
		return apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED, 0, nil
	case "expired":
		return apiv1.ChangeSetState_CHANGE_SET_STATE_EXPIRED, 0, nil
	}
	var current uint64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT max(number) FROM revisions`).Scan(&current); err != nil {
		return 0, 0, err
	}
	switch {
	case expires <= s.cfg.Now().UnixMilli():
		return apiv1.ChangeSetState_CHANGE_SET_STATE_EXPIRED, 0, nil
	case base != current:
		return apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT, 0, nil
	case state == "approved": // the manifest waits for the signatures of the voters (plans/23)
		return apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING, 0, nil
	}
	return apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED, 0, nil
}

// ApproveChangeSet adds the approval or the rejection of the calling user to a proposed change set (plans/19).
func (c *changeService) ApproveChangeSet(ctx context.Context, req *connect.Request[apiv1.ApproveChangeSetRequest]) (*connect.Response[apiv1.ApproveChangeSetResponse], error) {
	s := c.s
	user, err := s.ownerOfCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.changeLimit(user); err != nil {
		return nil, err
	}
	ap := &raftv1.Approval{}
	if err := proto.Unmarshal(req.Msg.GetApproval().GetBody(), ap); err != nil {
		return nil, invalid("malformed approval")
	}
	if ap.GetUserId() != user {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("the approval is not of the user of this device"))
	}
	if err := s.changeDevice(ctx, user); err != nil {
		return nil, err
	}
	var id string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM change_sets WHERE hash = ?`, ap.GetChangeSetHash()).Scan(&id); err != nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no change set with this hash"))
	}
	identity, _ := s.k8sIdentityFields(ctx) // plan 66 §4
	payload, err := proto.Marshal(&raftv1.ApproveChangeSet{Approval: req.Msg.GetApproval(), TimeMs: s.cfg.Now().UnixMilli(),
		RootApproval: req.Msg.GetRootApproval()})
	if err != nil {
		return nil, err
	}
	entry, err := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPROVE_CHANGE_SET,
		Payload: payload, Signer: user})
	if err != nil {
		return nil, err
	}
	if err := s.apply(ctx, entry); err != nil {
		return nil, err
	}
	state, rev, err := s.changeSetState(ctx, id)
	if err != nil {
		return nil, err
	}
	action := auditChangeApproved
	if ap.GetDecision() == raftv1.Approval_DECISION_REJECT {
		action = auditChangeRejectedBy
	}
	details := map[string]any{"device": deviceFrom(ctx).id, "state": state.String(), "revision": rev}
	if req.Msg.GetRootApproval() != nil {
		// Break-glass (ADR-0035): all admins must see it, with the reason of the owner (plan 47 §7.3).
		action = auditBreakGlass
		root := &raftv1.Approval{}
		_ = proto.Unmarshal(req.Msg.GetRootApproval().GetBody(), root)
		if r := root.GetBreakGlassReason(); r != "" {
			details["reason"] = r
		}
		s.log.Warn("alert: break-glass approval with the offline root", "change_set", id, "user", user, "revision", rev,
			"reason", root.GetBreakGlassReason())
		s.metrics.alerts.WithLabelValues("break_glass").Inc()
	}
	s.audit(ctx, user, action, id, details)
	if state == apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		s.auditK8sIdentity(ctx, user, id, identity)
	}
	return connect.NewResponse(&apiv1.ApproveChangeSetResponse{State: state, Revision: rev}), nil
}

// getChangeSet returns a change set with its state, approvals, and for a proposed change set its review now.
func (s *Server) getChangeSet(ctx context.Context, id string, review bool) (*apiv1.GetChangeSetResponse, error) {
	state, rev, err := s.changeSetState(ctx, id)
	if err != nil {
		return nil, err
	}
	var signedRaw, effects []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT signed, coalesce(effects_hash, X'') FROM change_sets WHERE id = ?`, id).
		Scan(&signedRaw, &effects); err != nil {
		return nil, err
	}
	resp := &apiv1.GetChangeSetResponse{State: state, Revision: rev, ChangeSet: &signv1.Signed{}, Effects: &apiv1.Effects{EffectsHash: effects}}
	if err := proto.Unmarshal(signedRaw, resp.ChangeSet); err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT signed FROM change_set_approvals WHERE change_set_id = ? ORDER BY time_ms, user_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		ap := &signv1.Signed{}
		if err := proto.Unmarshal(raw, ap); err != nil {
			return nil, err
		}
		resp.Approvals = append(resp.Approvals, ap)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if review && state == apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		cs := &raftv1.ChangeSet{}
		if err := proto.Unmarshal(resp.ChangeSet.GetBody(), cs); err != nil {
			return nil, err
		}
		author := cs.GetAuthorUserId()
		if author == "" {
			author = cs.GetProposerId() // plan 43 §6: the review of a change set of a proposer
		}
		rv, err := s.previewWith(ctx, author, cs.GetOperations(), s.cfg.Now().UnixMilli(),
			len(cs.GetDocumentHash()) > 0)
		if err != nil {
			return nil, err
		}
		resp.Effects = apiEffects(ctx, s.cfg.State, rv)
	}
	return resp, nil
}

// changeSetReader returns the user of the session and whether the user can read all change sets (a reading role).
// A user without one reads only the own change sets (F02 of the security review): a change set has the policy,
// the members of the groups and the approvers.
func (s *Server) changeSetReader(ctx context.Context) (string, bool, error) {
	user, err := s.ownerOfCaller(ctx)
	if err != nil {
		return "", false, err
	}
	if _, err := s.caller(ctx, readRoles); err != nil {
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			return user, false, nil
		}
		return "", false, err
	}
	return user, true, nil
}

func (c *changeService) GetChangeSet(ctx context.Context, req *connect.Request[apiv1.GetChangeSetRequest]) (*connect.Response[apiv1.GetChangeSetResponse], error) {
	user, all, err := c.s.changeSetReader(ctx)
	if err != nil {
		return nil, err
	}
	if !all {
		// S-304: fail closed. A change set of a proposer has no user as its author (NULL).
		var author string
		err := c.s.cfg.State.QueryRowContext(ctx, `SELECT coalesce(author_user_id, '') FROM change_sets WHERE id = ?`,
			req.Msg.GetChangeSetId()).Scan(&author)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil, connect.NewError(connect.CodeNotFound, errors.New("no such change set"))
		case err != nil:
			return nil, err
		case author != user:
			return nil, connect.NewError(connect.CodePermissionDenied,
				errors.New("the user has no role to read the change sets of other users"))
		}
	}
	resp, err := c.s.getChangeSet(ctx, req.Msg.GetChangeSetId(), true)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// ListChangeSets lists change sets in a state (default: proposed), the newest first, with their review.
func (c *changeService) ListChangeSets(ctx context.Context, req *connect.Request[apiv1.ListChangeSetsRequest]) (*connect.Response[apiv1.ListChangeSetsResponse], error) {
	s := c.s
	user, all, err := s.changeSetReader(ctx)
	if err != nil {
		return nil, err
	}
	want := req.Msg.GetState()
	if want == apiv1.ChangeSetState_CHANGE_SET_STATE_UNSPECIFIED {
		want = apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED
	}
	limit := int(req.Msg.GetPageSize())
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	ids, err := column(ctx, s.cfg.State, `SELECT id FROM change_sets WHERE ? OR author_user_id = ?
		ORDER BY created_ms DESC, id DESC`, all, user)
	if err != nil {
		return nil, err
	}
	out := &apiv1.ListChangeSetsResponse{}
	for _, id := range ids {
		if len(out.ChangeSets) >= limit {
			break
		}
		state, _, err := s.changeSetState(ctx, id)
		if err != nil {
			return nil, err
		}
		if state != want {
			continue
		}
		r, err := s.getChangeSet(ctx, id, true)
		if err != nil {
			return nil, err
		}
		out.ChangeSets = append(out.ChangeSets, r)
	}
	return connect.NewResponse(out), nil
}

// ListRevisions returns the newest revisions (without operations).
func (c *changeService) ListRevisions(ctx context.Context, req *connect.Request[apiv1.ListRevisionsRequest]) (*connect.Response[apiv1.ListRevisionsResponse], error) {
	s := c.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	limit := req.Msg.GetLimit()
	if limit == 0 || limit > 1000 {
		limit = 20
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT r.number FROM revisions r ORDER BY r.number DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	var numbers []uint64
	for rows.Next() {
		var n uint64
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		numbers = append(numbers, n)
	}
	rows.Close()
	resp := &apiv1.ListRevisionsResponse{}
	for _, n := range numbers {
		r, err := s.revision(ctx, n)
		if err != nil {
			return nil, err
		}
		if !req.Msg.GetOperations() {
			r.Operations, r.Undo = nil, nil
		}
		resp.Revisions = append(resp.Revisions, r)
	}
	return connect.NewResponse(resp), nil
}

// GetRevision returns a revision with its operations and its undo operations.
func (c *changeService) GetRevision(ctx context.Context, req *connect.Request[apiv1.GetRevisionRequest]) (*connect.Response[apiv1.GetRevisionResponse], error) {
	s := c.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	r, err := s.revision(ctx, req.Msg.GetNumber())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no such revision"))
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetRevisionResponse{Revision: r}), nil
}

func (s *Server) revision(ctx context.Context, n uint64) (*apiv1.Revision, error) {
	r := &apiv1.Revision{Number: n}
	var csID, author, login sql.NullString
	var signed, undo []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT r.change_set_id, r.hash, r.prev_hash, r.applied_ms, r.undo,
			coalesce(c.author_user_id, c.proposer_id), coalesce(u.login, 'proposer ' || p.name), c.signed
		FROM revisions r LEFT JOIN change_sets c ON c.id = r.change_set_id LEFT JOIN users u ON u.id = c.author_user_id
		LEFT JOIN proposers p ON p.id = c.proposer_id
		WHERE r.number = ?`, n).Scan(&csID, &r.Hash, &r.PrevHash, &r.AppliedMs, &undo, &author, &login, &signed)
	if err != nil {
		return nil, err
	}
	r.ChangeSetId, r.AuthorUserId, r.AuthorLogin = csID.String, author.String, login.String
	if signed != nil {
		sc := &signv1.Signed{}
		cs := &raftv1.ChangeSet{}
		if err := proto.Unmarshal(signed, sc); err != nil {
			return nil, err
		}
		if err := proto.Unmarshal(sc.GetBody(), cs); err != nil {
			return nil, err
		}
		r.Operations = cs.GetOperations()
	}
	if undo != nil {
		list := &raftv1.OperationList{}
		if err := proto.Unmarshal(undo, list); err != nil {
			return nil, err
		}
		r.Reversible, r.Undo = true, list.GetOperations()
	}
	return r, nil
}

// ownerOfCaller returns the user of the session; a change set of this user must be signed with a device of the
// user (the FSM checks it).
func (s *Server) ownerOfCaller(ctx context.Context) (string, error) {
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return "", err
	}
	return sess.GetUserId(), nil
}

// changeDevice checks that the device of the request can sign a change set or an approval of the user: an active
// device of the user (the state machine accepts only such a signature; plans/16). A session on another device can
// only read. Before the review, so that the user does not do the review and the step-up for nothing (a bug report of
// 2026-12-01).
func (s *Server) changeDevice(ctx context.Context, user string) error {
	d := deviceFrom(ctx)
	if d == nil {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("a change needs a device of the user"))
	}
	var owner, state, login string
	err := s.cfg.State.QueryRowContext(ctx, `SELECT coalesce(d.owner_user_id, ''), d.state,
		coalesce((SELECT login FROM users WHERE id = ?2), ?2) FROM devices d WHERE d.id = ?1`, d.id, user).Scan(&owner, &state, &login)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("this host is not a device of %s: a change "+
			"needs an active device of %s; a login here can only read", user, user))
	case err != nil:
		return err
	case owner != user:
		who := "another user"
		if owner == "" {
			who = "a profile, not a user"
		} else {
			var o string
			if s.cfg.State.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, owner).Scan(&o) == nil {
				who = o
			}
		}
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("this device belongs to %s: a change of %s "+
			"needs an active device of %s (a login on another device can only read)", who, login, login))
	case state != "active":
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("this device is %s: a change of %s needs an "+
			"active device", state, login))
	}
	return nil
}

// maxPreviews is the number of parallel previews of change sets (F01): a preview holds the write lock of the state
// database (it runs the operations and rolls them back), and the state machine waits for it.
const maxPreviews = 2

// preview is fsm.Preview with a limit of parallel calls; a call waits for a free place until its deadline.
func (s *Server) preview(ctx context.Context, author string, ops []*raftv1.Operation, nowMs int64) (*fsm.Review, error) {
	return s.previewWith(ctx, author, ops, nowMs, false)
}

// previewWith is preview; document: a change set of a network document (plan 43: the deletion rule, the devices of a
// group stay), so that the review is the review of the state machine.
func (s *Server) previewWith(ctx context.Context, author string, ops []*raftv1.Operation, nowMs int64, document bool) (*fsm.Review, error) {
	select {
	case s.previews <- struct{}{}:
	case <-ctx.Done():
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many previews at the same time; try again"))
	}
	defer func() { <-s.previews }()
	if err := checkIdentityRules(ops); err != nil {
		return nil, err
	}
	if document {
		return fsm.PreviewDocument(ctx, s.cfg.State, author, ops, nowMs)
	}
	return fsm.Preview(ctx, s.cfg.State, author, ops, nowMs)
}

// apiEndpoints returns the API endpoints of this node in the current manifest (plan 31, question 172: they can
// change after the start of the node), or the ones of its configuration.
func (s *Server) apiEndpoints(ctx context.Context) []string {
	if m, err := s.CurrentManifest(ctx); err == nil {
		for _, n := range m.GetNodes() {
			if n.GetId() == s.cfg.NodeID && len(n.GetApiEndpoints()) > 0 {
				return n.GetApiEndpoints()
			}
		}
	}
	return s.cfg.APIEndpoints
}
