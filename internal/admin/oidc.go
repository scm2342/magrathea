package admin

// The OIDC identity providers and the login with OIDC (release 0.21, plan 32 §11.1).

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/oidcflow"
	"google.golang.org/protobuf/proto"
)

// OidcCallbackPath is the path of the loopback redirect (plan 32 §3).
const OidcCallbackPath = oidcflow.CallbackPath

// LoopbackRedirect is the redirect URI to register at the IdP for the client browser: any port (RFC 8252 7.3).
const LoopbackRedirect = "http://127.0.0.1" + OidcCallbackPath

// ListIdps returns the IdPs of the network.
func (c *Client) ListIdps(ctx context.Context) ([]*apiv1.Idp, error) {
	resp, err := c.idps(ctx)
	return resp.GetIdps(), err
}

// ListIdpsFull returns the IdPs, the identity rules and the setting oidc.role_device (S-16).
func (c *Client) ListIdpsFull(ctx context.Context) (*apiv1.ListIdpsResponse, error) {
	return c.idps(ctx)
}

func (c *Client) idps(ctx context.Context) (*apiv1.ListIdpsResponse, error) {
	var resp *connect.Response[apiv1.ListIdpsResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListIdps(ctx, connect.NewRequest(&apiv1.ListIdpsRequest{}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// IdentityRules returns the text of the identity rules (plan 32 §7.4).
func (c *Client) IdentityRules(ctx context.Context) (string, error) {
	resp, err := c.idps(ctx)
	return resp.GetIdentityRules(), err
}

// Idp finds an IdP by name (nil: none).
func (c *Client) Idp(ctx context.Context, name string) (*apiv1.Idp, error) {
	list, err := c.ListIdps(ctx)
	if err != nil {
		return nil, err
	}
	for _, i := range list {
		if i.GetName() == name {
			return i, nil
		}
	}
	return nil, nil
}

// IdpClientSpec is a client of IdpSpec. Auth empty: secret with a Secret or when the client has a sealed secret
// already (it stays), else none. Secret empty with Auth secret: the client keeps its sealed secret.
type IdpClientSpec struct {
	Kind, ClientID, Auth, Secret string
}

// IdpSpec is the input of PutIdpOp. Empty fields get the defaults (sub, preferred_username, account); for an IdP
// that exists, they keep its values.
type IdpSpec struct {
	Name, Issuer, KeyClaim, LoginClaim, Coupling string
	InsecureHTTP                                 bool
	Clients                                      []IdpClientSpec     // nil: the clients stay (an IdP that exists)
	Settings                                     *raftv1.IdpSettings // nil: the settings stay; a field 0: the default
}

// PutIdpOp makes the operation PutIdp: a new IdP, or the IdP with the name with changes. The secrets are sealed to
// the credential key of the network on this device: they are never in plain text in the change set.
func (c *Client) PutIdpOp(ctx context.Context, spec IdpSpec) (*raftv1.PutIdp, error) {
	old, err := c.Idp(ctx, spec.Name)
	if err != nil {
		return nil, err
	}
	op := &raftv1.PutIdp{Name: spec.Name, Issuer: spec.Issuer, KeyClaim: spec.KeyClaim, LoginClaim: spec.LoginClaim,
		Coupling: spec.Coupling, InsecureHttp: spec.InsecureHTTP}
	pick := func(v, was, def string) string {
		switch {
		case v != "":
			return v
		case was != "":
			return was
		}
		return def
	}
	oldClients := map[string]*apiv1.IdpClientInfo{}
	if old != nil {
		op.Id = old.GetId()
		op.InsecureHttp = spec.InsecureHTTP || (spec.Issuer == "" && old.GetInsecureHttp())
		for _, cl := range old.GetClients() {
			oldClients[cl.GetKind()] = cl
		}
	} else if op.Id, err = c.NewID(ids.Idp); err != nil {
		return nil, err
	}
	op.Issuer = pick(spec.Issuer, old.GetIssuer(), "")
	op.KeyClaim = pick(spec.KeyClaim, old.GetKeyClaim(), "sub")
	op.LoginClaim = pick(spec.LoginClaim, old.GetLoginClaim(), "preferred_username")
	op.Coupling = pick(spec.Coupling, old.GetCoupling(), "account")
	op.Settings = spec.Settings
	if op.Settings == nil {
		op.Settings = old.GetSettings()
	}
	if spec.Clients == nil {
		for _, cl := range old.GetClients() {
			op.Clients = append(op.Clients, &raftv1.IdpClient{Kind: cl.GetKind(), ClientId: cl.GetClientId(), Auth: cl.GetAuth(),
				SealedSecret: cl.GetSealedSecret()})
		}
		return op, nil
	}
	var pub *[32]byte
	for _, s := range spec.Clients {
		cl := &raftv1.IdpClient{Kind: s.Kind, ClientId: s.ClientID, Auth: s.Auth}
		if cl.Auth == "" { // a new secret, or the sealed secret of the client stays
			cl.Auth = "none"
			if s.Secret != "" || oldClients[s.Kind].GetHasSecret() {
				cl.Auth = "secret"
			}
		}
		if cl.Auth == "secret" {
			switch {
			case s.Secret != "":
				if pub == nil {
					if pub, err = c.credentialKey(ctx); err != nil {
						return nil, err
					}
				}
				if cl.SealedSecret, err = credential.Seal(pub, &raftv1.CredentialSecret{Version: 1,
					UserId: credential.IdpSecretUser(op.Id), CredentialId: s.Kind,
					Secret: &raftv1.CredentialSecret_IdpClientSecret{IdpClientSecret: s.Secret}}); err != nil {
					return nil, err
				}
			case oldClients[s.Kind].GetHasSecret():
				cl.SealedSecret = oldClients[s.Kind].GetSealedSecret()
			default:
				return nil, fmt.Errorf("admin: the client %s needs its secret", s.Kind)
			}
		}
		op.Clients = append(op.Clients, cl)
	}
	return op, nil
}

// RemoveIdpOp is the operation RemoveIdp.
func RemoveIdpOp(id string) *raftv1.Operation { return Op(&raftv1.RemoveIdp{Id: id}) }

// LinkUserIdpOp makes the operation SetUserIdp for the login: the account (the value of the key claim) of the IdP
// with the name; idp empty removes the link.
func (c *Client) LinkUserIdpOp(ctx context.Context, login, idp, key string) (*raftv1.SetUserIdp, error) {
	user, err := c.UserID(ctx, login)
	if err != nil {
		return nil, err
	}
	op := &raftv1.SetUserIdp{UserId: user}
	if idp == "" {
		return op, nil
	}
	i, err := c.Idp(ctx, idp)
	if err != nil {
		return nil, err
	}
	if i == nil {
		return nil, fmt.Errorf("admin: no IdP %q", idp)
	}
	op.IdpId, op.IdpKey = i.GetId(), key
	return op, nil
}

// IdpDescriptor makes a join descriptor without a token for the enrollment with the IdP (release 0.21, plan 32 §3):
// not a secret; all users of the IdP can share it. valid 0: 365 days.
func (c *Client) IdpDescriptor(ctx context.Context, idp string, valid time.Duration) (string, error) {
	var resp *connect.Response[apiv1.MakeJoinDescriptorResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.MakeJoinDescriptor(ctx, connect.NewRequest(&apiv1.MakeJoinDescriptorRequest{Idp: idp,
			ValidMs: valid.Milliseconds()}))
		return err
	})
	if err != nil {
		return "", err
	}
	return resp.Msg.GetText(), nil
}

// BeginOidc begins a login (or a step-up) with the IdP.
func (c *Client) BeginOidc(ctx context.Context, req *apiv1.BeginOidcLoginRequest) (*apiv1.BeginOidcLoginResponse, error) {
	var resp *connect.Response[apiv1.BeginOidcLoginResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.BeginOidcLogin(ctx, connect.NewRequest(req))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// CompleteOidc completes a login: it keeps the session in c.Session. pending: a device grant that the user did
// not confirm yet.
func (c *Client) CompleteOidc(ctx context.Context, req *apiv1.CompleteOidcLoginRequest) (pending bool, err error) {
	var resp *connect.Response[apiv1.CompleteOidcLoginResponse]
	err = c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.CompleteOidcLogin(ctx, connect.NewRequest(req))
		return err
	})
	if err != nil {
		return false, err
	}
	if resp.Msg.GetPending() {
		return true, nil
	}
	c.Session, c.userID, c.Confirmation = resp.Msg.GetSession(), "", resp.Msg.GetConfirmation()
	return false, nil
}

// OidcOptions are the options of a login with OIDC.
type OidcOptions struct {
	Idp           string
	StepUp        bool
	ChangeSetHash []byte
	// Open opens the authorization URL in a browser (the loopback flow); it can only print it.
	Open func(url string) error
	// Show shows the user code of the device grant; Device selects the device grant.
	Device bool
	Web    bool // the redirect URI of the edge (release 0.22): Open gets the link for a browser on any device
	Show   func(userCode, uri, uriComplete string)
	// OnSuccess runs after the login in the handler of the redirect (the loopback flow), before the answer to the
	// browser (the web GUI saves the session); Redirect, when set, is the page of the answer (a redirect).
	OnSuccess func() error
	Redirect  string
	// PromptLogin asks the IdP for a login also with a valid IdP session (plan 68 §4.3, USE-11): the second try after
	// a login without a confirmation (failed: auth-time).
	PromptLogin bool
}

// LoginOidc logs in with the IdP: the loopback flow (a listener on 127.0.0.1 with a random port gets the redirect)
// or the device grant. It keeps the session in c.Session.
func (c *Client) LoginOidc(ctx context.Context, o OidcOptions) error {
	req := &apiv1.BeginOidcLoginRequest{Idp: o.Idp, StepUp: o.StepUp, ChangeSetHash: o.ChangeSetHash,
		PromptLogin: o.PromptLogin}
	begin := func(ctx context.Context, flow string, port uint32) (*apiv1.BeginOidcLoginResponse, error) {
		req.Flow, req.Port = flow, port
		return c.BeginOidc(ctx, req)
	}
	complete := func(ctx context.Context, b *apiv1.BeginOidcLoginResponse, state, code, errText string) (bool, error) {
		return c.CompleteOidc(ctx, &apiv1.CompleteOidcLoginRequest{Challenge: b.GetChallenge(), State: state, Code: code,
			Error: errText})
	}
	return oidcflow.Run(ctx, oidcflow.Options{Device: o.Device, Web: o.Web, Open: o.Open, Show: o.Show, OnSuccess: o.OnSuccess,
		Redirect: o.Redirect}, begin, complete)
}

// IdpText is the text of an IdP: the settings, the clients, the redirect URI to register.
func IdpText(i *apiv1.Idp) string {
	var b strings.Builder
	fmt.Fprintf(&b, "name:        %s\nissuer:      %s\nkey claim:   %s\nlogin claim: %s\ncoupling:    %s\nusers:       %d\n",
		i.GetName(), i.GetIssuer(), i.GetKeyClaim(), i.GetLoginClaim(), i.GetCoupling(), i.GetUsers())
	if i.GetInsecureHttp() {
		b.WriteString("WARNING:     plain HTTP to the IdP (only for tests)\n")
	}
	if t := IdpAuthTimeText(i); t != "" { // plan 68 §4.3 (SEC-15)
		fmt.Fprintf(&b, "auth_time:   %s\n", t)
	}
	for _, cl := range i.GetClients() {
		secret := ""
		if cl.GetHasSecret() {
			secret = " (secret sealed to the credential key)"
		}
		fmt.Fprintf(&b, "client %-7s %s, auth %s%s\n", cl.GetKind()+":", cl.GetClientId(), cl.GetAuth(), secret)
	}
	if st := i.GetSettings(); st != nil {
		ms := func(v int64, zero string) string {
			switch {
			case v == -1:
				return zero
			case v == 0:
				return "off"
			}
			return DurationText(time.Duration(v) * time.Millisecond)
		}
		fmt.Fprintf(&b, "liveness:    refresh every %s, browser login every %s, auth max age %s, unreachable grace %s "+
			"(resume %s), mass refusal %d%% (at least %d), logout effect %s, at most %d IdP groups\n",
			ms(st.GetRefreshIntervalMs(), ""), ms(st.GetBrowserMaxAgeMs(), "off"), ms(st.GetAuthMaxAgeMs(), "off"),
			ms(st.GetUnreachableGraceMs(), "unlimited"), st.GetUnreachableResume(), st.GetMassRefusalPercent(),
			st.GetMassRefusalMin(), st.GetLogoutEffect(), st.GetMaxIdpGroups())
		fmt.Fprintf(&b, "SCIM brake:  more deactivations than %d%% of the users (at least %d) in %s are held for a human\n",
			st.GetScimMassPercent(), st.GetScimMassMin(), ms(st.GetScimMassWindowMs(), ""))
	}
	fmt.Fprintf(&b, "redirect URI of the client browser (any port, RFC 8252): %s\n", LoopbackRedirect)
	b.WriteString("  (Keycloak: http://127.0.0.1/*; the device grant needs no redirect URI)\n")
	return b.String()
}

// IdpGroups returns the candidates and the IdP-managed groups of the IdP (empty: none), and the memberships of
// approve (plan 32 §11.6).
func (c *Client) IdpGroups(ctx context.Context, idp string) (*apiv1.ListIdpGroupsResponse, error) {
	var resp *connect.Response[apiv1.ListIdpGroupsResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListIdpGroups(ctx, connect.NewRequest(&apiv1.ListIdpGroupsRequest{Idp: idp}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// RuleMembershipOp is the decision on the proposal of approve of the login in the group.
func (c *Client) RuleMembershipOp(ctx context.Context, login, group string, approve bool) (*raftv1.DecideRuleMembership, error) {
	l, err := c.IdpGroups(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, m := range l.GetMemberships() {
		if m.GetLogin() == login && m.GetGroup() == group && m.GetState() == "proposed" {
			return &raftv1.DecideRuleMembership{UserId: m.GetUserId(), GroupId: m.GetGroupId(), Approve: approve}, nil
		}
	}
	return nil, fmt.Errorf("admin: no proposal of %s in the group %s", login, group)
}

// GroupIdpOp makes the group IdP-managed with the value of the IdP (idp empty: a local group again).
func (c *Client) GroupIdpOp(ctx context.Context, group, idp, value string) (*raftv1.SetGroupIdp, error) {
	groups, err := c.Groups(ctx)
	if err != nil {
		return nil, err
	}
	op := &raftv1.SetGroupIdp{IdpValue: value}
	for _, g := range groups {
		if g.GetName() == group {
			op.GroupId = g.GetId()
		}
	}
	if op.GroupId == "" {
		return nil, fmt.Errorf("admin: no group %s", group)
	}
	if idp != "" {
		i, err := c.Idp(ctx, idp)
		if err != nil {
			return nil, err
		}
		if i == nil {
			return nil, fmt.Errorf("admin: no IdP %q", idp)
		}
		op.IdpId = i.GetId()
	}
	return op, nil
}

// Edges returns the attachments of the network to edges (release 0.22).
func (c *Client) Edges(ctx context.Context) ([]*apiv1.EdgeAttachment, error) {
	var resp *connect.Response[apiv1.ListEdgesResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListEdges(ctx, connect.NewRequest(&apiv1.ListEdgesRequest{}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetEdges(), nil
}

// NewScimToken makes a new SCIM bearer token (release 0.23): 32 random bytes, base64url, with the prefix mgscim_.
func NewScimToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "mgscim_" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ScimState returns the SCIM state of an IdP (release 0.23): the token, the counts, the held deactivations.
func (c *Client) ScimState(ctx context.Context, idp string) (*apiv1.GetScimStateResponse, error) {
	var resp *connect.Response[apiv1.GetScimStateResponse]
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.GetScimState(ctx, connect.NewRequest(&apiv1.GetScimStateRequest{Idp: idp}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// RemoveLocalCredentialsOp is the operation RemoveLocalCredentials for the login (release 0.36, plan 32 §2.11). The
// own login comes from WhoAmI (S-141): a user without a role can not list the users.
func (c *Client) RemoveLocalCredentialsOp(ctx context.Context, login string) (*raftv1.RemoveLocalCredentials, error) {
	if who, err := c.WhoAmI(ctx); err == nil && who.GetLogin() == login && who.GetUserId() != "" {
		return &raftv1.RemoveLocalCredentials{UserId: who.GetUserId()}, nil
	}
	user, err := c.UserID(ctx, login)
	if err != nil {
		return nil, err
	}
	return &raftv1.RemoveLocalCredentials{UserId: user}, nil
}

// IdpSettingField is a limit of an IdP (admin idp put, the web GUI; plan 32 §2.9, §13.1).
type IdpSettingField struct{ Name, Usage string }

// IdpSettingFields are the limits of an IdP: the flags of admin idp put and the fields of the form of the web GUI.
var IdpSettingFields = []IdpSettingField{
	{"refresh-interval", "the refresh of the refresh token of each user (default 1h, at least 5m)"},
	{"browser-max-age", "a browser login of each user at least this often (default 720h; off: none)"},
	{"auth-max-age", "the maximum age of auth_time (default off)"},
	{"unreachable-grace", "the users lapse after the IdP did not answer for this time (default 24h; or unlimited)"},
	{"unreachable-resume", "auto (default: the next refresh resumes) or login"},
	{"mass-refusal-percent", "more refusals in an hour stop the lapses (default 20)"},
	{"mass-refusal-min", "the minimum number of refused users for the brake (default 5)"},
	{"logout-effect", "sessions (default) or devices (the coupling session sets devices)"},
	{"max-idp-groups", "the groups that a user gets from the IdP (default 16)"},
	{"scim-mass-percent", "SCIM: more deactivations in the window are held for a human (default 10)"},
	{"scim-mass-min", "SCIM: the minimum number of deactivations for the brake (default 20)"},
	{"scim-mass-window", "SCIM: the window of the mass brake (default 1h)"},
}

// IdpSettingsWith returns the settings old with the given values (by the names of IdpSettingFields; an empty value
// keeps the setting). nil: no value given, the settings stay. prefix is put before the name in an error ("-" for a
// flag).
func IdpSettingsWith(old *raftv1.IdpSettings, set map[string]string, prefix string) (*raftv1.IdpSettings, error) {
	given := false
	for _, v := range set {
		given = given || strings.TrimSpace(v) != ""
	}
	if !given {
		return nil, nil
	}
	s := &raftv1.IdpSettings{}
	if old != nil {
		s = proto.Clone(old).(*raftv1.IdpSettings)
	}
	dur := func(name string, special map[string]int64, to *int64) error {
		v := strings.TrimSpace(set[name])
		if v == "" {
			return nil
		}
		if n, ok := special[v]; ok {
			*to = n
			return nil
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s%s %q: a duration", prefix, name, v)
		}
		*to = d.Milliseconds()
		return nil
	}
	num := func(name string, to *uint32) error {
		v := strings.TrimSpace(set[name])
		if v == "" {
			return nil
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return fmt.Errorf("%s%s %q: a number", prefix, name, v)
		}
		*to = uint32(n)
		return nil
	}
	for _, err := range []error{
		dur("refresh-interval", nil, &s.RefreshIntervalMs),
		dur("browser-max-age", map[string]int64{"off": -1}, &s.BrowserMaxAgeMs),
		dur("auth-max-age", map[string]int64{"off": 0}, &s.AuthMaxAgeMs),
		dur("unreachable-grace", map[string]int64{"unlimited": -1}, &s.UnreachableGraceMs),
		num("mass-refusal-percent", &s.MassRefusalPercent),
		num("mass-refusal-min", &s.MassRefusalMin),
		num("max-idp-groups", &s.MaxIdpGroups),
		num("scim-mass-percent", &s.ScimMassPercent),
		num("scim-mass-min", &s.ScimMassMin),
		dur("scim-mass-window", nil, &s.ScimMassWindowMs),
	} {
		if err != nil {
			return nil, err
		}
	}
	if v := strings.TrimSpace(set["unreachable-resume"]); v != "" {
		s.UnreachableResume = v
	}
	if v := strings.TrimSpace(set["logout-effect"]); v != "" {
		s.LogoutEffect = v
	}
	return s, nil
}
