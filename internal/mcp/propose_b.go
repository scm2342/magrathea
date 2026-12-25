package mcp

// The tools of plan 55 step d, area B (§7): the proposals of the IdPs, of the edge and the access requests, of the
// server nodes (relay, routing, the settings of the cluster) and of the device features; the reads idp descriptor
// and idp rules test. Not here (the guard rails of §3): the identity rules, the roles of IdP devices, a role of a
// new user, the trust of the nodes; and the secrets (a client secret, a new SCIM token; plan 22).

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// backendB are the functions of the Backend for area B (admin.Client has them).
type backendB interface {
	Idp(ctx context.Context, name string) (*apiv1.Idp, error)
	PutIdpOp(ctx context.Context, spec admin.IdpSpec) (*raftv1.PutIdp, error)
	RuleMembershipOp(ctx context.Context, login, group string, approve bool) (*raftv1.DecideRuleMembership, error)
	AccessDecisionOp(ctx context.Context, ref string, owner *admin.AccessOwner) (*raftv1.DecideAccessRequest, error)
	IdpDescriptor(ctx context.Context, idp string, valid time.Duration) (string, error)
}

// addAreaB adds the tools of area B.
func addAreaB(s *mcp.Server, t *tools) {
	addPropose(s, t, "propose_idp_put", "Propose a new OIDC identity provider, or changes of one (as `magrathea admin"+
		" idp put`): the issuer, the claims, the coupling, the client IDs and the limits. A client secret is not an"+
		" input: the user sets it in the CLI; the secret of a confidential client stays."+proposeNote, false,
		t.proposeIdpPut)
	addPropose(s, t, "propose_idp_remove", "Propose the removal of an identity provider (its users can not log in with"+
		" it)."+proposeNote, true, t.proposeIdpRemove)
	addPropose(s, t, "propose_idp_scim_token_remove", "Propose the removal of the SCIM token of an identity provider"+
		" (SCIM stops). A new token is a secret: the user makes it in the CLI."+proposeNote, true, t.proposeScimTokenRemove)
	addPropose(s, t, "propose_idp_scim_hold", "Propose the decision about the deactivations that the mass brake of SCIM"+
		" holds (get_scim_state): approve (the users are deactivated) or reject."+proposeNote, false, t.proposeScimHold)
	addPropose(s, t, "propose_idp_local_credentials", "Propose the setting oidc.local_credentials: refused (the users"+
		" of an IdP have no password or TOTP of Magrathea) or permitted."+proposeNote, false, t.proposeLocalCredentials)
	addPropose(s, t, "propose_idp_membership", "Propose the decision about a membership that the identity rules"+
		" proposed (list_idp_groups): approve or reject."+proposeNote, false, t.proposeIdpMembership)
	addRead(s, "get_idp_descriptor", "The join descriptor of an identity provider (as `magrathea admin idp"+
		" descriptor`): the join file for the enrollment with the IdP, without a token. Not a secret: each user of the"+
		" IdP can use it. Optional: the validity (default 365d, at most 3 years).", t.idpDescriptor)
	if t.o.RulesTest != nil {
		addRead(s, "test_identity_rules", "Analyze: the result of the identity rules (CEL) for the claims of an ID token"+
			" (as `magrathea admin idp rules test`): the groups, the proposals, the enrollment mode and the profile, or"+
			" denied. Default: the rules of the network; or a draft text. Local, changes nothing.", t.testIdentityRules)
	}
	addPropose(s, t, "propose_edge_attach", "Propose the attachment of an edge (as `magrathea admin edge attach`): the"+
		" public URL, the relay URL and an optional pin of its TLS key. The credential nodes publish to it."+proposeNote,
		false, t.proposeEdgeAttach)
	addPropose(s, t, "propose_edge_detach", "Propose the removal of the attachment of an edge."+proposeNote, true,
		t.proposeEdgeDetach)
	addPropose(s, t, "propose_access_requests", "Propose the access requests through the edge on or off."+proposeNote,
		false, t.proposeAccessRequests)
	addPropose(s, t, "propose_access_approve", "Propose the approval of an access request (list_access_requests): the"+
		" device belongs to an existing user, to a new user without a role, or to a profile. The human must compare"+
		" the verification code with the code on the device. A role of a new user is not an input: the user gives it in"+
		" the CLI or the web GUI."+proposeNote, false, t.proposeAccessApprove)
	addPropose(s, t, "propose_access_deny", "Propose the denial of an access request."+proposeNote, true,
		t.proposeAccessDeny)
	addPropose(s, t, "propose_node_relay", "Propose a server node as a Nebula relay, or not."+proposeNote, false,
		t.proposeNodeRelay)
	addPropose(s, t, "propose_node_routing", "Propose the gate of server nodes as gateways and exit nodes (on is"+
		" critical)."+proposeNote, false, t.proposeNodeRouting)
	addPropose(s, t, "propose_node_settings", "Propose settings of the cluster (as `magrathea admin node setting`): the"+
		" voter management and target, max_replica_staleness, the OTLP endpoint of the server nodes."+proposeNote, false,
		t.proposeNodeSettings)
	addPropose(s, t, "propose_feature_settings", "Propose the quota and the grace period of the device features (as"+
		" `magrathea admin feature setting`)."+proposeNote, false, t.proposeFeatureSettings)
	addPropose(s, t, "propose_feature_hold", "Propose to hold a device feature in its phase, or to release it."+
		proposeNote, false, t.proposeFeatureHold)
	addPropose(s, t, "propose_feature_enable", "Propose to enable a device feature at once, without the quota and the"+
		" grace period: the devices without it can not renew (critical)."+proposeNote, false, t.proposeFeatureEnable)
}

// parseSpan parses a duration such as 90m, 24h or 30d.
func parseSpan(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		if d, err := strconv.Atoi(n); err == nil && d >= 0 {
			return time.Duration(d) * 24 * time.Hour, nil
		}
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%q: a duration such as 90m, 24h or 30d", v)
	}
	return d, nil
}

// decision is approve (true) or reject (false).
func decision(v string) (bool, error) {
	switch v {
	case "approve":
		return true, nil
	case "reject":
		return false, nil
	}
	return false, fmt.Errorf("decision %q: approve or reject", v)
}

// idpOf is the IdP with the name.
func (t *tools) idpOf(ctx context.Context, name string) (*apiv1.Idp, error) {
	i, err := t.b.Idp(ctx, name)
	if err != nil {
		return nil, err
	}
	if i == nil {
		return nil, notFound("IdP", name, "list_idps", "IdPs")
	}
	return i, nil
}

type IdpClientInput struct {
	Kind     string `json:"kind" jsonschema:"browser, device or web" enum:"browser,device,web"`
	ClientID string `json:"client_id" jsonschema:"the client ID at the IdP"`
}

type IdpPutInput struct {
	Name         string            `json:"name" jsonschema:"the name of the IdP (a DNS label)"`
	Issuer       string            `json:"issuer,omitempty" jsonschema:"the issuer URL (https); a new IdP needs it, a change keeps the value"`
	KeyClaim     string            `json:"key_claim,omitempty" jsonschema:"the claim of the user key (default sub)"`
	LoginClaim   string            `json:"login_claim,omitempty" jsonschema:"the claim of the login (default preferred_username)"`
	Coupling     string            `json:"coupling,omitempty" jsonschema:"account (default), session or login-only"`
	InsecureHTTP bool              `json:"insecure_http,omitempty" jsonschema:"permit an issuer over plain HTTP: only for tests"`
	Clients      []IdpClientInput  `json:"clients,omitempty" jsonschema:"the clients (the complete list; omitted: the clients stay)"`
	Settings     map[string]string `json:"settings,omitempty" jsonschema:"the limits by the names of the flags of idp put (refresh-interval, browser-max-age, auth-max-age, unreachable-grace, unreachable-resume, mass-refusal-percent, mass-refusal-min, logout-effect, max-idp-groups, the limits of SCIM); omitted: they stay"`
}

func (t *tools) proposeIdpPut(ctx context.Context, in IdpPutInput) ([]*raftv1.Operation, error) {
	if in.Name == "" {
		return nil, errors.New("the name of the IdP is necessary")
	}
	spec := admin.IdpSpec{Name: in.Name, Issuer: in.Issuer, KeyClaim: in.KeyClaim, LoginClaim: in.LoginClaim,
		Coupling: in.Coupling, InsecureHTTP: in.InsecureHTTP}
	if in.Clients != nil {
		spec.Clients = []admin.IdpClientSpec{}
		for _, c := range in.Clients {
			if !slices.Contains([]string{"browser", "device", "web"}, c.Kind) || c.ClientID == "" {
				return nil, fmt.Errorf("client %q: the kind browser, device or web, and the client ID", c.Kind)
			}
			spec.Clients = append(spec.Clients, admin.IdpClientSpec{Kind: c.Kind, ClientID: c.ClientID})
		}
	}
	if len(in.Settings) > 0 {
		known := map[string]bool{}
		for _, f := range admin.IdpSettingFields {
			known[f.Name] = true
		}
		for k := range in.Settings {
			if !known[k] {
				return nil, fmt.Errorf("unknown setting %q", k)
			}
		}
		old, err := t.b.Idp(ctx, in.Name)
		if err != nil {
			return nil, err
		}
		if spec.Settings, err = admin.IdpSettingsWith(old.GetSettings(), in.Settings, ""); err != nil {
			return nil, err
		}
	}
	op, err := t.b.PutIdpOp(ctx, spec)
	if err != nil {
		return nil, err
	}
	if op.GetIssuer() == "" {
		return nil, errors.New("a new IdP needs the issuer")
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type IdpName struct {
	Name string `json:"name" jsonschema:"the name of the IdP"`
}

func (t *tools) proposeIdpRemove(ctx context.Context, in IdpName) ([]*raftv1.Operation, error) {
	i, err := t.idpOf(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.RemoveIdpOp(i.GetId())}, nil
}

type IdpRef struct {
	Idp string `json:"idp" jsonschema:"the name of the IdP"`
}

func (t *tools) proposeScimTokenRemove(ctx context.Context, in IdpRef) ([]*raftv1.Operation, error) {
	i, err := t.idpOf(ctx, in.Idp)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetScimToken{IdpId: i.GetId(), Remove: true})}, nil
}

type ScimHoldInput struct {
	Idp      string `json:"idp" jsonschema:"the name of the IdP"`
	Decision string `json:"decision" jsonschema:"approve or reject" enum:"approve,reject"`
}

func (t *tools) proposeScimHold(ctx context.Context, in ScimHoldInput) ([]*raftv1.Operation, error) {
	approve, err := decision(in.Decision)
	if err != nil {
		return nil, err
	}
	i, err := t.idpOf(ctx, in.Idp)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.DecideScimHold{IdpId: i.GetId(), Approve: approve})}, nil
}

type LocalCredentialsInput struct {
	Mode string `json:"mode" jsonschema:"refused or permitted" enum:"refused,permitted"`
}

func (t *tools) proposeLocalCredentials(_ context.Context, in LocalCredentialsInput) ([]*raftv1.Operation, error) {
	if in.Mode != "refused" && in.Mode != "permitted" {
		return nil, fmt.Errorf("mode %q: refused or permitted", in.Mode)
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetOidcLocalCredentials{Mode: in.Mode})}, nil
}

type IdpMembershipInput struct {
	Login    string `json:"user" jsonschema:"the login of the user"`
	Group    string `json:"group" jsonschema:"the name of the group"`
	Decision string `json:"decision" jsonschema:"approve or reject" enum:"approve,reject"`
}

func (t *tools) proposeIdpMembership(ctx context.Context, in IdpMembershipInput) ([]*raftv1.Operation, error) {
	approve, err := decision(in.Decision)
	if err != nil {
		return nil, err
	}
	op, err := t.b.RuleMembershipOp(ctx, in.Login, in.Group, approve)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type DescriptorInput struct {
	Idp   string `json:"idp" jsonschema:"the name of the IdP"`
	Valid string `json:"valid,omitempty" jsonschema:"the validity, for example 30d (default 365d, at most 3 years)"`
}

type Descriptor struct {
	Text string `json:"text"` // the join file
}

func (t *tools) idpDescriptor(ctx context.Context, in DescriptorInput) (Descriptor, error) {
	valid := 365 * 24 * time.Hour
	if in.Valid != "" {
		var err error
		if valid, err = parseSpan(in.Valid); err != nil {
			return Descriptor{}, err
		}
	}
	if valid <= 0 || valid > 3*365*24*time.Hour {
		return Descriptor{}, errors.New("the validity: more than 0, at most 3 years")
	}
	text, err := t.b.IdpDescriptor(ctx, in.Idp, valid)
	return Descriptor{Text: text}, err
}

type RulesTestInput struct {
	Rules  string         `json:"rules,omitempty" jsonschema:"a draft of the identity rules (default: the rules of the network)"`
	Idp    string         `json:"idp" jsonschema:"the IdP of the claims"`
	Claims map[string]any `json:"claims" jsonschema:"the claims of an ID token (a JSON object)"`
	Login  string         `json:"login,omitempty" jsonschema:"user.login for the rules"`
}

type RulesTestResult struct {
	Result string `json:"result"`
}

func (t *tools) testIdentityRules(ctx context.Context, in RulesTestInput) (RulesTestResult, error) {
	if in.Idp == "" || in.Claims == nil {
		return RulesTestResult{}, errors.New("the IdP and the claims are necessary")
	}
	text := in.Rules
	if text == "" {
		l, err := t.b.ListIdpsFull(ctx)
		if err != nil {
			return RulesTestResult{}, err
		}
		text = l.GetIdentityRules()
	}
	out, err := t.o.RulesTest(text, in.Idp, in.Claims, in.Login)
	return RulesTestResult{Result: out}, err
}

type EdgeAttachInput struct {
	PublicURL string `json:"public_url" jsonschema:"the public URL of the edge (https)"`
	RelayURL  string `json:"relay_url,omitempty" jsonschema:"the relay URL https://<host>[:<port>] for the nodes (default: the host of the public URL)"`
	SPKI      string `json:"spki,omitempty" jsonschema:"a pin of the TLS key of the edge: the SHA-256 of its SPKI in hex (default: the web PKI)"`
}

func (t *tools) proposeEdgeAttach(_ context.Context, in EdgeAttachInput) ([]*raftv1.Operation, error) {
	if in.PublicURL == "" {
		return nil, errors.New("the public URL is necessary")
	}
	op := &raftv1.SetEdgeAttachment{PublicUrl: in.PublicURL, RelayUrl: in.RelayURL}
	if in.SPKI != "" {
		b, err := hex.DecodeString(strings.ReplaceAll(in.SPKI, ":", ""))
		if err != nil || len(b) != 32 {
			return nil, errors.New("spki: 32 bytes in hex")
		}
		op.Spki = b
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type EdgeURL struct {
	PublicURL string `json:"public_url" jsonschema:"the public URL of the edge"`
}

func (t *tools) proposeEdgeDetach(_ context.Context, in EdgeURL) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetEdgeAttachment{PublicUrl: in.PublicURL, Remove: true})}, nil
}

type OnOff struct {
	On bool `json:"on" jsonschema:"on (true) or off (false)"`
}

func (t *tools) proposeAccessRequests(_ context.Context, in OnOff) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetRequestAccess{On: in.On})}, nil
}

type AccessApproveInput struct {
	Request     string `json:"request" jsonschema:"the ID of the access request, or the device name of one open request"`
	User        string `json:"user,omitempty" jsonschema:"the device belongs to this existing user (login)"`
	NewUser     string `json:"new_user,omitempty" jsonschema:"the device belongs to a new local user with this login, without a role"`
	DisplayName string `json:"display_name,omitempty" jsonschema:"the display name of the new user (default: the login)"`
	Profile     string `json:"profile,omitempty" jsonschema:"the device belongs to this profile"`
	Mode        string `json:"mode,omitempty" jsonschema:"the approval mode: auto (default), auto-restricted, holding or approval" enum:"auto,auto-restricted,holding,approval"`
}

func (t *tools) proposeAccessApprove(ctx context.Context, in AccessApproveInput) ([]*raftv1.Operation, error) {
	n := 0
	for _, v := range []string{in.User, in.NewUser, in.Profile} {
		if v != "" {
			n++
		}
	}
	if n != 1 {
		return nil, errors.New("give one of user, new_user or profile")
	}
	if in.Mode == "" {
		in.Mode = "auto"
	}
	if !slices.Contains([]string{"auto", "auto-restricted", "holding", "approval"}, in.Mode) {
		return nil, fmt.Errorf("mode %q: auto, auto-restricted, holding or approval", in.Mode)
	}
	owner := &admin.AccessOwner{User: in.User, Profile: in.Profile, Mode: in.Mode}
	if in.NewUser != "" { // plan 55 §3: without a role
		owner.NewUser = &raftv1.CreateUser{Login: in.NewUser, DisplayName: in.DisplayName}
	}
	op, err := t.b.AccessDecisionOp(ctx, in.Request, owner)
	if err != nil {
		return nil, err
	}
	if len(op.GetNewUser().GetRoles()) > 0 {
		return nil, errors.New("a role of a new user is not a proposal of MCP")
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type AccessRef struct {
	Request string `json:"request" jsonschema:"the ID of the access request, or the device name of one open request"`
}

func (t *tools) proposeAccessDeny(ctx context.Context, in AccessRef) ([]*raftv1.Operation, error) {
	op, err := t.b.AccessDecisionOp(ctx, in.Request, nil)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

// nodeIDOf is the ID of the server node with the name.
func (t *tools) nodeIDOf(ctx context.Context, name string) (string, error) {
	l, err := t.b.Nodes(ctx)
	if err != nil {
		return "", err
	}
	for _, n := range l.GetNodes() {
		if n.GetName() == name {
			return n.GetId(), nil
		}
	}
	return "", notFound("server node", name, "list_server_nodes", "server nodes")
}

type NodeRelayInput struct {
	Node  string `json:"node" jsonschema:"the name of the server node"`
	Relay bool   `json:"relay" jsonschema:"a relay (true) or not (false)"`
}

func (t *tools) proposeNodeRelay(ctx context.Context, in NodeRelayInput) ([]*raftv1.Operation, error) {
	id, err := t.nodeIDOf(ctx, in.Node)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetNodeRelay{NodeId: id, Relay: in.Relay})}, nil
}

type NodeRoutingInput struct {
	Enabled bool `json:"enabled" jsonschema:"server nodes can be gateways and exit nodes (true; critical) or not"`
}

func (t *tools) proposeNodeRouting(_ context.Context, in NodeRoutingInput) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetNodeRouting{Enabled: in.Enabled})}, nil
}

type NodeSettingsInput struct {
	Management   string `json:"management,omitempty" jsonschema:"the voter management: manual or automatic (omitted: it stays)"`
	Target       uint32 `json:"target,omitempty" jsonschema:"the voter target: 3 or 5 (omitted: it stays)"`
	MaxStaleness string `json:"max_staleness,omitempty" jsonschema:"max_replica_staleness: budget, off, or a duration of at least 1h"`
	OTLP         string `json:"otlp,omitempty" jsonschema:"the OTLP/HTTP endpoint of the server nodes (https://…; off: none)"`
}

func (t *tools) proposeNodeSettings(ctx context.Context, in NodeSettingsInput) ([]*raftv1.Operation, error) {
	var ops []*raftv1.Operation
	if in.MaxStaleness != "" {
		op, err := admin.ReplicaStalenessOp(in.MaxStaleness)
		if err != nil {
			return nil, err
		}
		ops = append(ops, admin.Op(op))
	}
	if in.OTLP != "" {
		endpoint := in.OTLP
		if endpoint == "off" {
			endpoint = ""
		}
		ops = append(ops, admin.Op(&raftv1.SetTelemetryExport{OtlpEndpoint: endpoint}))
	}
	if in.Management != "" || in.Target != 0 {
		if in.Management != "" && in.Management != "manual" && in.Management != "automatic" {
			return nil, fmt.Errorf("management %q: manual or automatic", in.Management)
		}
		if in.Target != 0 && in.Target != 3 && in.Target != 5 {
			return nil, fmt.Errorf("target %d: 3 or 5", in.Target)
		}
		l, err := t.b.Nodes(ctx)
		if err != nil {
			return nil, err
		}
		op := &raftv1.SetVoterSettings{Management: in.Management, Target: in.Target}
		if op.Management == "" {
			op.Management = l.GetVoterManagement()
		}
		if op.Target == 0 {
			op.Target = l.GetVoterTarget()
		}
		ops = append(ops, admin.Op(op))
	}
	if len(ops) == 0 {
		return nil, errors.New("give at least one setting")
	}
	return ops, nil
}

type FeatureSettingsInput struct {
	QuotaPercent uint32 `json:"quota_percent,omitempty" jsonschema:"the percent of the active devices that a device feature needs for the notice (50 to 100; omitted: it stays)"`
	Grace        string `json:"grace,omitempty" jsonschema:"the time from the notice to the enable, at least 24h, for example 14d (omitted: it stays)"`
}

func (t *tools) proposeFeatureSettings(ctx context.Context, in FeatureSettingsInput) ([]*raftv1.Operation, error) {
	if in.QuotaPercent == 0 && in.Grace == "" {
		return nil, errors.New("give the quota or the grace period")
	}
	cur, err := t.b.Features(ctx)
	if err != nil {
		return nil, err
	}
	op := &raftv1.SetDeviceFeatureSettings{QuotaPercent: cur.GetQuotaPercent(), GraceMs: cur.GetGraceMs()}
	if in.QuotaPercent != 0 {
		if in.QuotaPercent < 50 || in.QuotaPercent > 100 {
			return nil, errors.New("the quota: 50 to 100 percent")
		}
		op.QuotaPercent = in.QuotaPercent
	}
	if in.Grace != "" {
		g, err := parseSpan(in.Grace)
		if err != nil {
			return nil, err
		}
		if g < 24*time.Hour {
			return nil, errors.New("the grace period: at least 24h")
		}
		op.GraceMs = g.Milliseconds()
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type FeatureHoldInput struct {
	Feature string `json:"feature" jsonschema:"the device feature, for example device/…"`
	Hold    bool   `json:"hold" jsonschema:"hold it in its phase (true) or release it (false)"`
}

// deviceFeature checks the name of a device feature.
func deviceFeature(name string) error {
	if !strings.HasPrefix(name, "device/") {
		return fmt.Errorf("no device feature %q (get_features: the names start with device/)", name)
	}
	return nil
}

func (t *tools) proposeFeatureHold(_ context.Context, in FeatureHoldInput) ([]*raftv1.Operation, error) {
	if err := deviceFeature(in.Feature); err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.HoldDeviceFeature{Feature: in.Feature, Hold: in.Hold})}, nil
}

type FeatureName struct {
	Feature string `json:"feature" jsonschema:"the device feature, for example device/…"`
}

func (t *tools) proposeFeatureEnable(_ context.Context, in FeatureName) ([]*raftv1.Operation, error) {
	if err := deviceFeature(in.Feature); err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.EnableDeviceFeature{Feature: in.Feature})}, nil
}
