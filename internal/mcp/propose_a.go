package mcp

// Plan 55 step d, area A (§7): the proposals of devices, users, groups and profiles, and the invitation without a
// token. Each tool makes the operations of the CLI command; a human approves the proposal. Not here:
//   - the roles of a user (user roles, user create -roles): a guard rail of MCP (§3);
//   - admin device left: the signed statement of a device applies at once, without a change set: MCP can not
//     propose it (as device revoke -local, §3).

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// backendA are the functions of the client library that the tools of area A need.
type backendA interface {
	IdpDescriptor(ctx context.Context, idp string, valid time.Duration) (string, error)
	LinkUserIdpOp(ctx context.Context, login, idp, key string) (*raftv1.SetUserIdp, error)
	GroupIdpOp(ctx context.Context, group, idp, value string) (*raftv1.SetGroupIdp, error)
	RemoveLocalCredentialsOp(ctx context.Context, login string) (*raftv1.RemoveLocalCredentials, error)
}

func addAreaA(s *mcp.Server, t *tools) {
	addRead(s, "get_invitation", "The invitation without a token (the same as `magrathea admin invite`): the link of"+
		" the edge (<public URL>/j), or with idp the join descriptor of the IdP (MGJ1). Not a secret: a device joins"+
		" with it only through the login at the IdP or an access request.", t.getInvitation)
	addPropose(s, t, "propose_device_suspend", "Propose the suspension of a device (its certificate is not renewed;"+
		" activate it again later)."+proposeNote, false, t.deviceState("suspended"))
	addPropose(s, t, "propose_device_activate", "Propose the activation of a suspended device."+proposeNote, false,
		t.deviceState("active"))
	addPropose(s, t, "propose_device_confirm_oidc", "Propose the confirmation of a device of an OIDC user: then the"+
		" device gets the roles of its user."+proposeNote, false, t.proposeConfirmOidc)
	addPropose(s, t, "propose_device_idle", "Propose the own idle limit and confirmation limit of a device: a"+
		" duration (for example 60d), off, or inherit."+proposeNote, false, t.deviceIdle)
	addPropose(s, t, "propose_user_idle", "Propose the idle limit and the confirmation limit of the devices of a user:"+
		" a duration (for example 60d), off, or inherit."+proposeNote, false, t.userIdle)
	addPropose(s, t, "propose_group_idle", "Propose the idle limit and the confirmation limit of the user devices of the"+
		" users of a group (the group layer: the shortest value of the groups of a user wins; a value of the user or the"+
		" device wins over the groups): a duration (for example 60d, or 8h: the users log in again after 8 hours), off,"+
		" or inherit."+proposeNote, false, t.groupIdle)
	addPropose(s, t, "propose_profile_idle", "Propose the idle limit and the confirmation limit of the devices of a"+
		" profile: a duration (for example 60d), off, or inherit."+proposeNote, false, t.profileIdle)
	addPropose(s, t, "propose_idle_defaults", "Propose the network defaults of the idle limit and the confirmation"+
		" limit of user devices and service devices (a duration, or off). A value that is not given stays."+
		proposeNote, false, t.proposeIdleDefaults)
	addPropose(s, t, "propose_device_limit", "Propose how many devices each user can have (the network default; the"+
		" devices that are there stay): a number, or off. More devices or off: risk high."+proposeNote, false,
		t.proposeDeviceLimit)
	addPropose(s, t, "propose_user_device_limit", "Propose how many devices one user can have: a number, off, or"+
		" inherit (the network default)."+proposeNote, false, t.proposeUserDeviceLimit)
	addPropose(s, t, "propose_device_presence", "Propose the view of the connected devices on or off (risk high)."+
		proposeNote, false, t.proposePresence)
	addPropose(s, t, "propose_device_settings", "Propose the lifecycle settings of devices: the period of"+
		" auto-restricted, the expiry of pending devices, and auto-restricted for the devices of users without a role."+
		" A value that is not given stays."+proposeNote, false, t.proposeDeviceSettings)
	addPropose(s, t, "propose_user_create", "Propose a new user without a role (a role is a decision of a human in"+
		" the CLI or the web GUI). Then invite the user with propose_join_token."+proposeNote, false, t.proposeUserCreate)
	addPropose(s, t, "propose_user_disable", "Propose to disable a user (the devices stop at the end of their"+
		" certificates)."+proposeNote, false, t.userState("disabled"))
	addPropose(s, t, "propose_user_enable", "Propose to enable a disabled user."+proposeNote, false, t.userState("active"))
	addPropose(s, t, "propose_user_remove", "Propose the removal of a user (the login is free again; it can not be"+
		" rolled back)."+proposeNote, true, t.proposeUserRemove)
	addPropose(s, t, "propose_user_idp", "Propose the account of a user at an OIDC identity provider (idp and key),"+
		" or no account (neither)."+proposeNote, false, t.proposeUserIdp)
	addPropose(s, t, "propose_user_remove_credentials", "Propose the removal of the password, the TOTP secret and the"+
		" recovery codes of a user of an IdP (the passkeys stay)."+proposeNote, true, t.proposeRemoveCredentials)
	addPropose(s, t, "propose_group_create", "Propose a new group."+proposeNote, false, t.proposeGroupCreate)
	addPropose(s, t, "propose_group_idp", "Propose the IdP group of a group (the IdP and the value of its groups"+
		" claim), or no IdP (neither). With approve: each membership from the IdP is a proposal for an approver."+
		proposeNote, false, t.proposeGroupIdp)
	addPropose(s, t, "propose_profile_put", "Propose a profile (new, or the complete definition of an existing one):"+
		" the outage budget, the bootstrap lifetime, the approval mode, the groups, strict outbound, the key rotation"+
		" and whether an admin can turn on the debug session of its devices."+proposeNote, false, t.proposeProfilePut)
}

// parseDur is a duration of the CLI: a number of days (30d) or a Go duration (48h).
func parseDur(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%q: a number of days", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

type InvitationInput struct {
	Idp       string `json:"idp,omitempty" jsonschema:"the IdP of a join descriptor (without an edge: necessary)"`
	ValidDays int    `json:"valid_days,omitempty" jsonschema:"with idp: the validity of the join descriptor in days, default 365"`
}

type Invitation struct {
	Invitation string `json:"invitation"`
	Note       string `json:"note"`
}

// getInvitation is admin invite without -qr (a QR code is for a screen). It has no token, thus no secret (plan 22):
// a read tool. A join token (a secret) is only propose_join_token, whose value does not come to the AI tool.
func (t *tools) getInvitation(ctx context.Context, in InvitationInput) (Invitation, error) {
	edge := ""
	if es, err := t.b.Edges(ctx); err == nil && len(es) > 0 {
		edge = es[0].GetPublicUrl()
	}
	var content string
	switch {
	case in.Idp != "":
		days := in.ValidDays
		if days <= 0 {
			days = 365
		}
		text, err := t.b.IdpDescriptor(ctx, in.Idp, time.Duration(days)*24*time.Hour)
		if err != nil {
			return Invitation{}, err
		}
		if content, err = joindesc.Invitation(text, edge); err != nil {
			return Invitation{}, err
		}
	case edge != "":
		content = strings.TrimRight(edge, "/") + "/j"
	default:
		return Invitation{}, errors.New("the network has no edge: give idp for a join descriptor of an IdP (or a token: propose_join_token)")
	}
	return Invitation{Invitation: content, Note: "not a secret: a device joins with it through the login at the IdP" +
		" or an access request"}, nil
}

type DeviceIn struct {
	Device string `json:"device" jsonschema:"the name of the device"`
}

func (t *tools) deviceState(state string) func(context.Context, DeviceIn) ([]*raftv1.Operation, error) {
	return func(ctx context.Context, in DeviceIn) ([]*raftv1.Operation, error) {
		d, err := t.b.Device(ctx, in.Device)
		if err != nil {
			return nil, err
		}
		return []*raftv1.Operation{admin.Op(&raftv1.SetDeviceState{DeviceId: d.GetId(), State: state})}, nil
	}
}

func (t *tools) proposeConfirmOidc(ctx context.Context, in DeviceIn) ([]*raftv1.Operation, error) {
	d, err := t.b.Device(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.ConfirmOidcDevice{DeviceId: d.GetId()})}, nil
}

// DeviceIdleIn, UserIdleIn and ProfileIdleIn are the inputs of the idle limits: one type for each tool, with its
// subject required (MCP-09, plan 67 B24).
type DeviceIdleIn struct {
	Device  string `json:"device" jsonschema:"the name of the device"`
	Idle    string `json:"idle,omitempty" jsonschema:"the idle limit: a duration (for example 60d), off, or inherit; empty: it stays"`
	Confirm string `json:"confirm,omitempty" jsonschema:"the confirmation limit: a duration (for example 365d), off, or inherit; empty: it stays"`
}

type UserIdleIn struct {
	User    string `json:"user" jsonschema:"the login of the user"`
	Idle    string `json:"idle,omitempty" jsonschema:"the idle limit: a duration (for example 60d), off, or inherit; empty: it stays"`
	Confirm string `json:"confirm,omitempty" jsonschema:"the confirmation limit: a duration (for example 365d), off, or inherit; empty: it stays"`
}

type GroupIdleIn struct {
	Group   string `json:"group" jsonschema:"the name of the group"`
	Idle    string `json:"idle,omitempty" jsonschema:"the idle limit: a duration (for example 60d), off, or inherit; empty: it stays"`
	Confirm string `json:"confirm,omitempty" jsonschema:"the confirmation limit: a duration (for example 8h: the users log in again after 8 hours), off, or inherit; empty: it stays"`
}

type ProfileIdleIn struct {
	Profile string `json:"profile" jsonschema:"the name of the profile"`
	Idle    string `json:"idle,omitempty" jsonschema:"the idle limit: a duration (for example 60d), off, or inherit; empty: it stays"`
	Confirm string `json:"confirm,omitempty" jsonschema:"the confirmation limit: a duration (for example 365d), off, or inherit; empty: it stays"`
}

// idleIn are the values of the three inputs of the idle limits.
type idleIn struct{ subject, idle, confirm string }

func (t *tools) deviceIdle(ctx context.Context, in DeviceIdleIn) ([]*raftv1.Operation, error) {
	return t.idleLimit(ctx, "device", idleIn{in.Device, in.Idle, in.Confirm})
}

func (t *tools) userIdle(ctx context.Context, in UserIdleIn) ([]*raftv1.Operation, error) {
	return t.idleLimit(ctx, "user", idleIn{in.User, in.Idle, in.Confirm})
}

func (t *tools) groupIdle(ctx context.Context, in GroupIdleIn) ([]*raftv1.Operation, error) {
	return t.idleLimit(ctx, "group", idleIn{in.Group, in.Idle, in.Confirm})
}

func (t *tools) profileIdle(ctx context.Context, in ProfileIdleIn) ([]*raftv1.Operation, error) {
	return t.idleLimit(ctx, "profile", idleIn{in.Profile, in.Idle, in.Confirm})
}

// idleLimit is admin user|group|profile|device idle -idle -confirm: the limits of one layer.
func (t *tools) idleLimit(ctx context.Context, kind string, in idleIn) ([]*raftv1.Operation, error) {
	if in.idle == "" && in.confirm == "" {
		return nil, errors.New("give idle, confirm or both (a duration, off or inherit)")
	}
	op := &raftv1.SetIdleLimit{}
	switch kind {
	case "user":
		users, err := t.b.Users(ctx)
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			if u.GetLogin() == in.subject {
				op.SubjectId, op.IdleMs, op.ConfirmMs = u.GetId(), u.GetIdleMs(), u.GetConfirmMs()
			}
		}
		if op.SubjectId == "" {
			return nil, notFound("user", in.subject, "list_users", "users")
		}
	case "group": // plan 68 §4.1
		groups, err := t.b.Groups(ctx)
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			if g.GetName() == in.subject {
				op.SubjectId, op.IdleMs, op.ConfirmMs = g.GetId(), g.GetIdleMs(), g.GetConfirmMs()
			}
		}
		if op.SubjectId == "" {
			return nil, notFound("group", in.subject, "list_groups", "groups")
		}
	case "profile":
		p, err := t.b.Profile(ctx, in.subject)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, notFound("profile", in.subject, "list_profiles", "profiles")
		}
		op.SubjectId, op.IdleMs, op.ConfirmMs = p.GetId(), p.GetIdleMs(), p.GetConfirmMs()
	default:
		d, err := t.b.Device(ctx, in.subject)
		if err != nil {
			return nil, err
		}
		op.SubjectId, op.IdleMs, op.ConfirmMs = d.GetId(), d.GetOwnIdleMs(), d.GetOwnConfirmMs()
	}
	var err error
	if in.idle != "" {
		if op.IdleMs, err = admin.ParseLimit(in.idle, true); err != nil {
			return nil, err
		}
	}
	if in.confirm != "" {
		if op.ConfirmMs, err = admin.ParseLimit(in.confirm, true); err != nil {
			return nil, err
		}
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type IdleDefaultsIn struct {
	UserDevices           string `json:"user_devices,omitempty" jsonschema:"the idle limit of the user devices (for example 30d, or off)"`
	ServiceDevices        string `json:"service_devices,omitempty" jsonschema:"the idle limit of the service devices"`
	ConfirmUserDevices    string `json:"confirm_user_devices,omitempty" jsonschema:"the confirmation limit of the user devices (for example 180d)"`
	ConfirmServiceDevices string `json:"confirm_service_devices,omitempty" jsonschema:"the confirmation limit of the service devices"`
}

func (t *tools) proposeIdleDefaults(ctx context.Context, in IdleDefaultsIn) ([]*raftv1.Operation, error) {
	if in.UserDevices == "" && in.ServiceDevices == "" && in.ConfirmUserDevices == "" && in.ConfirmServiceDevices == "" {
		return nil, errors.New("give at least one limit (list_server_nodes shows the current values)")
	}
	cur, err := t.b.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	op := &raftv1.SetNetworkIdle{IdleUserMs: cur.GetIdleUserMs(), IdleServiceMs: cur.GetIdleServiceMs(),
		ConfirmUserMs: cur.GetConfirmUserMs(), ConfirmServiceMs: cur.GetConfirmServiceMs()}
	for _, f := range []struct {
		v   string
		dst *int64
	}{{in.UserDevices, &op.IdleUserMs}, {in.ServiceDevices, &op.IdleServiceMs}, {in.ConfirmUserDevices, &op.ConfirmUserMs},
		{in.ConfirmServiceDevices, &op.ConfirmServiceMs}} {
		if f.v == "" {
			continue
		}
		if *f.dst, err = admin.ParseLimit(f.v, false); err != nil {
			return nil, err
		}
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type DeviceLimitIn struct {
	Limit string `json:"limit" jsonschema:"the number of devices (for example 20), or off (no limit)"`
}

func (t *tools) proposeDeviceLimit(_ context.Context, in DeviceLimitIn) ([]*raftv1.Operation, error) {
	n, err := admin.ParseDeviceLimit(in.Limit, false)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetDeviceLimit{Max: n})}, nil
}

type UserDeviceLimitIn struct {
	User  string `json:"user" jsonschema:"the login of the user"`
	Limit string `json:"limit" jsonschema:"the number of devices (for example 40), off (no limit), or inherit (the network default)"`
}

func (t *tools) proposeUserDeviceLimit(ctx context.Context, in UserDeviceLimitIn) ([]*raftv1.Operation, error) {
	if in.Limit == "" {
		return nil, errors.New("give the limit (a number, off or inherit)")
	}
	n, err := admin.ParseDeviceLimit(in.Limit, true)
	if err != nil {
		return nil, err
	}
	users, err := t.b.Users(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u.GetLogin() == in.User {
			return []*raftv1.Operation{admin.Op(&raftv1.SetDeviceLimit{UserId: u.GetId(), Max: n})}, nil
		}
	}
	return nil, fmt.Errorf("no user %q", in.User)
}

type OnIn struct {
	On bool `json:"on" jsonschema:"on (true) or off (false)"`
}

func (t *tools) proposePresence(_ context.Context, in OnIn) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetPresence{On: in.On})}, nil
}

type DeviceSettingsIn struct {
	Restricted         string `json:"restricted,omitempty" jsonschema:"the period of auto-restricted (for example 7d; 1h to 90d)"`
	PendingExpiry      string `json:"pending_expiry,omitempty" jsonschema:"a pending or quarantined device is revoked after this time (for example 30d)"`
	RestrictedForUsers string `json:"restricted_for_users,omitempty" jsonschema:"on: a new device of a user without a role is auto-restricted; on or off" enum:"on,off"`
}

// proposeDeviceSettings is admin device setting: the values that are not given stay.
func (t *tools) proposeDeviceSettings(ctx context.Context, in DeviceSettingsIn) ([]*raftv1.Operation, error) {
	if in.Restricted == "" && in.PendingExpiry == "" && in.RestrictedForUsers == "" {
		return nil, errors.New("give at least one setting (list_server_nodes shows the current values)")
	}
	if in.RestrictedForUsers != "" && in.RestrictedForUsers != "on" && in.RestrictedForUsers != "off" {
		return nil, errors.New("restricted_for_users: on or off")
	}
	cur, err := t.b.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	op := &raftv1.SetDeviceLifecycle{RestrictedMs: cur.GetRestrictedMs(), PendingExpiryMs: cur.GetPendingExpiryMs(),
		RestrictedForUsers: cur.GetRestrictedForUsers()}
	if in.Restricted != "" {
		d, err := parseDur(in.Restricted)
		if err != nil {
			return nil, err
		}
		op.RestrictedMs = d.Milliseconds()
	}
	if in.PendingExpiry != "" {
		d, err := parseDur(in.PendingExpiry)
		if err != nil {
			return nil, err
		}
		op.PendingExpiryMs = d.Milliseconds()
	}
	if in.RestrictedForUsers != "" {
		op.RestrictedForUsers = in.RestrictedForUsers == "on"
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type UserCreateIn struct {
	Login string `json:"user" jsonschema:"the login of the new user (a DNS label)"`
	Name  string `json:"name,omitempty" jsonschema:"the display name (default: the login)"`
}

// proposeUserCreate is admin user create without -roles (plan 55 §3: the roles are a guard rail of MCP). The input
// has no field of roles: the schema refuses one.
func (t *tools) proposeUserCreate(_ context.Context, in UserCreateIn) ([]*raftv1.Operation, error) {
	if in.Login == "" {
		return nil, errors.New("give the login")
	}
	id, err := t.b.NewID(ids.User)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(admin.NewUser(id, in.Login, in.Name, nil))}, nil
}

type UserIn struct {
	User string `json:"user" jsonschema:"the login of the user"`
}

func (t *tools) userState(state string) func(context.Context, UserIn) ([]*raftv1.Operation, error) {
	return func(ctx context.Context, in UserIn) ([]*raftv1.Operation, error) {
		uid, err := t.b.UserID(ctx, in.User)
		if err != nil {
			return nil, err
		}
		return []*raftv1.Operation{admin.Op(&raftv1.SetUserState{UserId: uid, State: state})}, nil
	}
}

func (t *tools) proposeUserRemove(ctx context.Context, in UserIn) ([]*raftv1.Operation, error) {
	uid, err := t.b.UserID(ctx, in.User)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.RemoveUser{UserId: uid})}, nil
}

type UserIdpIn struct {
	User string `json:"user" jsonschema:"the login of the user"`
	Idp  string `json:"idp,omitempty" jsonschema:"the name of the IdP; empty (and no key): no account"`
	Key  string `json:"key,omitempty" jsonschema:"the account at the IdP (the value of the claim of the coupling)"`
}

func (t *tools) proposeUserIdp(ctx context.Context, in UserIdpIn) ([]*raftv1.Operation, error) {
	if (in.Idp == "") != (in.Key == "") {
		return nil, errors.New("give both idp and key, or neither (no account)")
	}
	op, err := t.b.LinkUserIdpOp(ctx, in.User, in.Idp, in.Key)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

func (t *tools) proposeRemoveCredentials(ctx context.Context, in UserIn) ([]*raftv1.Operation, error) {
	op, err := t.b.RemoveLocalCredentialsOp(ctx, in.User)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type GroupCreateIn struct {
	Name string `json:"name" jsonschema:"the name of the new group"`
}

func (t *tools) proposeGroupCreate(_ context.Context, in GroupCreateIn) ([]*raftv1.Operation, error) {
	if in.Name == "" {
		return nil, errors.New("give the name")
	}
	id, err := t.b.NewID(ids.Group)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.CreateGroup{Id: id, Name: in.Name})}, nil
}

type GroupIdpIn struct {
	Group   string `json:"group" jsonschema:"the name of the group"`
	Idp     string `json:"idp,omitempty" jsonschema:"the name of the IdP; empty (and no value): the group has no IdP"`
	Value   string `json:"value,omitempty" jsonschema:"the value of the groups claim of the IdP"`
	Approve bool   `json:"approve,omitempty" jsonschema:"a group with critical access: each membership from the IdP is a proposal for an approver"`
}

func (t *tools) proposeGroupIdp(ctx context.Context, in GroupIdpIn) ([]*raftv1.Operation, error) {
	if (in.Idp == "") != (in.Value == "") {
		return nil, errors.New("give both idp and value, or neither (no IdP)")
	}
	op, err := t.b.GroupIdpOp(ctx, in.Group, in.Idp, in.Value)
	if err != nil {
		return nil, err
	}
	op.Approve = in.Approve
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type ProfileIn struct {
	Name              string   `json:"name" jsonschema:"the name of the profile"`
	OutageBudget      string   `json:"outage_budget,omitempty" jsonschema:"the outage budget (default 24h; the certificate lifetime is 4/3 of it plus 2 min)"`
	BootstrapLifetime string   `json:"bootstrap_lifetime,omitempty" jsonschema:"the lifetime of the bootstrap certificate (default 90d)"`
	Mode              string   `json:"mode,omitempty" jsonschema:"the approval mode of the profile (default auto)" enum:"auto,auto-restricted,holding,approval"`
	Groups            []string `json:"groups,omitempty" jsonschema:"the groups of the devices of the profile"`
	StrictOutbound    bool     `json:"strict_outbound,omitempty" jsonschema:"outbound rules only from the inbound rules of the peers"`
	KeyRotation       string   `json:"key_rotation,omitempty" jsonschema:"the devices rotate their keys after this time (default: 12 months)"`
	DebugPermitted    bool     `json:"debug_permitted,omitempty" jsonschema:"an admin can turn on the debug session of the devices"`
}

// proposeProfilePut is admin profile put: the complete definition (a value that is not given is the default of the
// CLI, not the old value).
func (t *tools) proposeProfilePut(ctx context.Context, in ProfileIn) ([]*raftv1.Operation, error) {
	if in.Name == "" {
		return nil, errors.New("give the name")
	}
	dur := func(s string, def time.Duration) (time.Duration, error) {
		if s == "" {
			return def, nil
		}
		return parseDur(s)
	}
	budget, err := dur(in.OutageBudget, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	boot, err := dur(in.BootstrapLifetime, 90*24*time.Hour)
	if err != nil {
		return nil, err
	}
	rotation, err := dur(in.KeyRotation, 0)
	if err != nil {
		return nil, err
	}
	mode := in.Mode
	if mode == "" {
		mode = "auto"
	}
	p := &raftv1.PutProfile{Name: in.Name, OutageBudgetMs: budget.Milliseconds(), BootstrapLifetimeMs: boot.Milliseconds(),
		ApprovalMode: mode, StrictOutbound: in.StrictOutbound, KeyRotationMs: rotation.Milliseconds(),
		DebugPermitted: in.DebugPermitted}
	old, err := t.b.Profile(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	if old != nil {
		p.Id = old.GetId()
	} else if p.Id, err = t.b.NewID(ids.Profile); err != nil {
		return nil, err
	}
	var names []string
	for _, g := range in.Groups {
		if g = strings.TrimSpace(g); g != "" {
			names = append(names, g)
		}
	}
	if p.GroupIds, err = t.b.GroupIDs(ctx, names); err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(p)}, nil
}
