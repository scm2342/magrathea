package mcp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The read tools of release 0.36 (question 348, plan 22 "Parity with the other frontends"): the information that
// the CLI, the TUI, the web GUI and the app show and that MCP did not show. Sensitive fields stay out: the secrets
// and the sealed values, the URL of the webhook, and (without -show) the email addresses and names of persons.

// addMore adds the read tools of release 0.36.
func addMore(s *mcp.Server, t *tools) {
	addRead(s, "list_profiles", "The profiles of the network: the groups of their devices, the outage"+
		" budget, the bootstrap lifetime, the approval mode, the key rotation, strict outbound, whether an admin can"+
		" turn on the debug mode of their devices, and the idle and confirmation limits.", t.listProfiles)
	addRead(s, "get_rollout", "The rollout of the last configuration change: the canary hosts and their"+
		" state, halted or done, and the hosts that wait for the end of the canary phase.", t.getRollout)
	addRead(s, "list_idps", "The OIDC identity providers: the issuer, the claims, the coupling, the clients"+
		" (without secrets), the liveness settings and the users; the identity rules (CEL) and the setting"+
		" oidc.role_device.", t.listIdps)
	addRead(s, "list_idp_groups", "The groups of an IdP: the values that the IdP sends (with the number of"+
		" users), the groups that the IdP manages, and the memberships that the identity rules proposed or that an"+
		" admin rejected."+untrusted, t.listIdpGroups)
	addRead(s, "get_scim_state", "The SCIM state of an IdP: whether it has a SCIM token (not the token),"+
		" the SCIM users and groups, and the users that the mass brake holds.", t.getScimState)
	addRead(s, "list_edges", "The edges of the network: the public URL, the relay URL and the pinned public"+
		" key (SPKI, hex).", t.listEdges)
	addRead(s, "list_access_requests", "The access requests through the edge: the device, the verification"+
		" code, the platform, the time, the state; the name and the email address that the person claims (not"+
		" verified) only if the session shows them."+untrusted, t.listAccessRequests)
	addRead(s, "get_webhook", "The webhook of the network: whether one is set (not its URL: it can contain"+
		" a token), the events, the deliveries that wait or failed, the last delivery, and the sender node.",
		t.getWebhook)
	addRead(s, "backup_status", "The automatic backups: the policy, the recipients, the targets with their"+
		" location (never a secret), a change that waits for the waiting time, the newest good backup, the last upload,"+
		" the check of a second node, and the warnings. Read only: an AI tool can not change a target.", t.backupStatus)
	addRead(s, "approvals_status", "The approval requirements of each risk class: the step-up of the author,"+
		" the approvals of other persons, their role and their step-up; a lowering that waits and its end; the classes"+
		" that the network can not satisfy. Read only: the owners change the table in the CLI or the web GUI; MCP has"+
		" no propose tool for it.",
		t.approvalsStatus)
	addRead(s, "get_revision", "One revision of the configuration: the operations (JSON, with \"name (ID)\") and the"+
		" operations of its rollback.", t.getRevision)
	addRead(s, "list_own_documents", "The documents for the user of this session: which wait, the"+
		" deadline, whether the device is restricted, and when the user accepted the current version. Read only: an"+
		" AI tool can not accept a document for a person."+untrusted, t.listOwnDocuments)
	addRead(s, "list_own_credentials", "The login credentials of the user of this session: the type (passkey, TOTP),"+
		" the name of a passkey, and the time of the registration. Never a secret.", t.listOwnCredentials)
}

// Profile is a profile of list_profiles.
type Profile struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Groups         []string `json:"groups"`
	OutageBudget   string   `json:"outage_budget"`
	Bootstrap      string   `json:"bootstrap_lifetime"`
	ApprovalMode   string   `json:"approval_mode"`
	KeyRotation    string   `json:"key_rotation"`
	StrictOutbound bool     `json:"strict_outbound,omitempty"`
	DebugPermitted bool     `json:"debug_permitted,omitempty"`
	IdleLimit      string   `json:"idle_limit"`    // inherit, off or a duration
	ConfirmLimit   string   `json:"confirm_limit"` // inherit, off or a duration
}

type ProfileList struct {
	Profiles []Profile `json:"profiles"`
}

func (t *tools) listProfiles(ctx context.Context, _ none) (ProfileList, error) {
	ps, err := t.b.Profiles(ctx)
	if err != nil {
		return ProfileList{}, err
	}
	out := ProfileList{Profiles: []Profile{}}
	for _, p := range ps {
		rot := "12 months"
		if ms := p.GetKeyRotationMs(); ms > 0 {
			rot = admin.LimitText(ms)
		}
		out.Profiles = append(out.Profiles, Profile{ID: p.GetId(), Name: p.GetName(), Groups: nonNil(p.GetGroups()),
			OutageBudget: limitText(p.GetOutageBudgetMs()), Bootstrap: limitText(p.GetBootstrapLifetimeMs()),
			ApprovalMode: p.GetApprovalMode(), KeyRotation: rot, StrictOutbound: p.GetStrictOutbound(),
			DebugPermitted: p.GetDebugPermitted(), IdleLimit: ownLimit(p.GetIdleMs()),
			ConfirmLimit: ownLimit(p.GetConfirmMs())})
	}
	return out, nil
}

// Rollout is the result of get_rollout.
type Rollout struct {
	Active     bool     `json:"active"` // false: no rollout
	Revision   uint64   `json:"revision,omitempty"`
	StartIndex uint64   `json:"start_index,omitempty"`
	State      string   `json:"state,omitempty"` // canary, halted or done
	Reason     string   `json:"reason,omitempty"`
	Started    string   `json:"started,omitempty"`
	Canaries   []Canary `json:"canaries"`
	Held       uint32   `json:"held_hosts"`
}

type Canary struct {
	Name  string `json:"name"`
	State string `json:"state"` // waiting, healthy, failed: <reason>
}

func (t *tools) getRollout(ctx context.Context, _ none) (Rollout, error) {
	r, err := t.b.Rollout(ctx)
	if err != nil {
		return Rollout{}, err
	}
	out := Rollout{Active: r.GetStartIndex() > 0, Revision: r.GetRevision(), StartIndex: r.GetStartIndex(),
		State: r.GetState(), Reason: r.GetReason(), Started: timeText(r.GetStartedMs()), Canaries: []Canary{},
		Held: r.GetHeld()}
	for _, c := range r.GetCanaries() {
		out.Canaries = append(out.Canaries, Canary{Name: c.GetName(), State: c.GetState()})
	}
	return out, nil
}

// Idp is an IdP of list_idps.
type Idp struct {
	ID           string      `json:"id"`
	Name         string      `json:"name"`
	Issuer       string      `json:"issuer"`
	KeyClaim     string      `json:"key_claim"`
	LoginClaim   string      `json:"login_claim"`
	Coupling     string      `json:"coupling"`
	InsecureHTTP bool        `json:"insecure_http,omitempty"` // plain HTTP to the IdP (only for tests)
	Users        uint32      `json:"users"`
	Clients      []IdpClient `json:"clients"`
	// The liveness settings with the defaults (plan 32 §2.9), as JSON.
	Settings map[string]any `json:"settings,omitempty"`
	// Plan 68 §4.3 (SEC-15): the users whose last IdP login had no auth_time (they can not start a network access with
	// a confirmation limit of 24 hours or shorter), and the users whose last login had it.
	LoginsWithoutAuthTime uint32 `json:"logins_without_auth_time"`
	LoginsWithAuthTime    uint32 `json:"logins_with_auth_time"`
}

// IdpClient is a client of an IdP; the secret stays sealed to the credential key (has_secret only).
type IdpClient struct {
	Kind      string `json:"kind"`
	ClientID  string `json:"client_id"`
	Auth      string `json:"auth"`
	HasSecret bool   `json:"has_secret,omitempty"`
}

type IdpList struct {
	Idps           []Idp  `json:"idps"`
	IdentityRules  string `json:"identity_rules,omitempty"`
	OidcRoleDevice string `json:"oidc_role_device,omitempty"` // role-waits, device-waits or none
	// Release 0.36 (plan 32 §2.11): oidc.local_credentials, and the users of an IdP with local credentials.
	OidcLocalCredentials         string `json:"oidc_local_credentials,omitempty"`
	IdpUsersWithLocalCredentials uint32 `json:"idp_users_with_local_credentials"`
}

func (t *tools) listIdps(ctx context.Context, _ none) (IdpList, error) {
	r, err := t.b.ListIdpsFull(ctx)
	if err != nil {
		return IdpList{}, err
	}
	out := IdpList{Idps: []Idp{}, IdentityRules: r.GetIdentityRules(), OidcRoleDevice: r.GetOidcRoleDevice(),
		OidcLocalCredentials: r.GetOidcLocalCredentials(), IdpUsersWithLocalCredentials: r.GetIdpUsersWithLocalCredentials()}
	for _, i := range r.GetIdps() {
		idp := Idp{ID: i.GetId(), Name: i.GetName(), Issuer: i.GetIssuer(), KeyClaim: i.GetKeyClaim(),
			LoginClaim: i.GetLoginClaim(), Coupling: i.GetCoupling(), InsecureHTTP: i.GetInsecureHttp(), Users: i.GetUsers(),
			Clients: []IdpClient{}, LoginsWithoutAuthTime: i.GetLoginsWithoutAuthTime(),
			LoginsWithAuthTime: i.GetLoginsWithAuthTime()}
		for _, c := range i.GetClients() {
			idp.Clients = append(idp.Clients, IdpClient{Kind: c.GetKind(), ClientID: c.GetClientId(), Auth: c.GetAuth(),
				HasSecret: c.GetHasSecret()})
		}
		if st := i.GetSettings(); st != nil {
			idp.Settings = protoMap(st)
		}
		out.Idps = append(out.Idps, idp)
	}
	return out, nil
}

// protoMap is a message as a JSON object (the names of the proto fields).
func protoMap(m proto.Message) map[string]any {
	var out map[string]any
	b, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(m)
	if err != nil || json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

type IdpInput struct {
	Idp string `json:"idp" jsonschema:"the name of the IdP"`
}

type IdpGroups struct {
	Candidates  []IdpGroupValue  `json:"values"` // the values of the IdP, the most users first
	Groups      []IdpGroup       `json:"groups"` // the groups that the IdP manages
	Memberships []RuleMembership `json:"memberships"`
}

type IdpGroupValue struct {
	Value string `json:"value"`
	Users uint32 `json:"users"`
}

type IdpGroup struct {
	Group string `json:"group"`
	Value string `json:"value"`
	Users uint32 `json:"users"`
}

// RuleMembership is a membership of an identity rule: proposed (waits for an admin) or rejected.
type RuleMembership struct {
	Login   string `json:"login"`
	UserID  string `json:"user_id"`
	Group   string `json:"group"`
	GroupID string `json:"group_id"`
	State   string `json:"state"`
	Since   string `json:"since,omitempty"`
}

func (t *tools) listIdpGroups(ctx context.Context, in IdpInput) (IdpGroups, error) {
	r, err := t.b.IdpGroups(ctx, in.Idp)
	if err != nil {
		return IdpGroups{}, err
	}
	out := IdpGroups{Candidates: []IdpGroupValue{}, Groups: []IdpGroup{}, Memberships: []RuleMembership{}}
	for _, c := range r.GetCandidates() {
		out.Candidates = append(out.Candidates, IdpGroupValue{Value: textsafe.Clean(c.GetValue()), Users: c.GetUsers()})
	}
	for _, g := range r.GetGroups() {
		out.Groups = append(out.Groups, IdpGroup{Group: g.GetGroup(), Value: textsafe.Clean(g.GetValue()), Users: g.GetUsers()})
	}
	for _, m := range r.GetMemberships() {
		out.Memberships = append(out.Memberships, RuleMembership{Login: m.GetLogin(), UserID: m.GetUserId(),
			Group: m.GetGroup(), GroupID: m.GetGroupId(), State: m.GetState(), Since: timeText(m.GetSinceMs())})
	}
	return out, nil
}

// ScimState is the result of get_scim_state.
type ScimState struct {
	Token        bool       `json:"token"` // the IdP has a SCIM token (never the token)
	TokenCreated string     `json:"token_created,omitempty"`
	Users        uint32     `json:"users"`
	Groups       uint32     `json:"groups"`
	Held         []ScimHeld `json:"held"` // the users that the mass brake holds
}

type ScimHeld struct {
	UserID string `json:"user_id"`
	Login  string `json:"login"`
	Held   string `json:"held"`
}

func (t *tools) getScimState(ctx context.Context, in IdpInput) (ScimState, error) {
	r, err := t.b.ScimState(ctx, in.Idp)
	if err != nil {
		return ScimState{}, err
	}
	out := ScimState{Token: r.GetToken(), TokenCreated: timeText(r.GetTokenCreatedMs()), Users: r.GetUsers(),
		Groups: r.GetGroups(), Held: []ScimHeld{}}
	for _, h := range r.GetHeld() {
		out.Held = append(out.Held, ScimHeld{UserID: h.GetUserId(), Login: h.GetLogin(), Held: timeText(h.GetHeldMs())})
	}
	return out, nil
}

type Edge struct {
	PublicURL string `json:"public_url"`
	RelayURL  string `json:"relay_url,omitempty"` // empty: the origin of public_url
	SPKI      string `json:"spki_pin,omitempty"`  // hex
}

type EdgeList struct {
	Edges []Edge `json:"edges"`
}

func (t *tools) listEdges(ctx context.Context, _ none) (EdgeList, error) {
	es, err := t.b.Edges(ctx)
	if err != nil {
		return EdgeList{}, err
	}
	out := EdgeList{Edges: []Edge{}}
	for _, e := range es {
		out.Edges = append(out.Edges, Edge{PublicURL: e.GetPublicUrl(), RelayURL: e.GetRelayUrl(),
			SPKI: hex.EncodeToString(e.GetSpki())})
	}
	return out, nil
}

// AccessRequest is an access request through the edge. The claimed name and email address of the person are not
// verified, and personal data: only with -show names and -show email (plans/22, question 28).
type AccessRequest struct {
	ID               string `json:"id"`
	Device           string `json:"device"`
	VerificationCode string `json:"verification_code"`
	Platform         string `json:"platform,omitempty"`
	Created          string `json:"created"`
	Expires          string `json:"expires"`
	State            string `json:"state"`               // open, denied or approved
	DeviceID         string `json:"device_id,omitempty"` // approved: the device
	ClaimedName      string `json:"claimed_name,omitempty"`
	ClaimedEmail     string `json:"claimed_email,omitempty"`
	// Release 0.40 (plan 47 §5.4): the documents that the requester accepted (their titles and versions).
	AcceptedDocuments []string `json:"accepted_documents,omitempty"`
}

type AccessRequests struct {
	RequestAccess bool            `json:"request_access"` // the network accepts access requests
	Requests      []AccessRequest `json:"requests"`
}

func (t *tools) listAccessRequests(ctx context.Context, _ none) (AccessRequests, error) {
	r, err := t.b.AccessRequests(ctx)
	if err != nil {
		return AccessRequests{}, err
	}
	out := AccessRequests{RequestAccess: r.GetRequestAccess(), Requests: []AccessRequest{}}
	for _, q := range r.GetRequests() {
		a := AccessRequest{ID: q.GetId(), Device: textsafe.Clean(q.GetName()), VerificationCode: q.GetVerificationCode(),
			Platform: textsafe.Clean(q.GetPlatform()), Created: timeText(q.GetCreatedMs()), Expires: timeText(q.GetExpiresMs()),
			State: q.GetState(), DeviceID: q.GetDeviceId()}
		for _, d := range q.GetAcceptedDocuments() {
			a.AcceptedDocuments = append(a.AcceptedDocuments, textsafe.Clean(d))
		}
		if t.o.Show["names"] {
			a.ClaimedName = textsafe.Clean(q.GetClaimedName())
		}
		if t.o.Show["email"] {
			a.ClaimedEmail = textsafe.Clean(q.GetClaimedEmail())
		}
		out.Requests = append(out.Requests, a)
	}
	return out, nil
}

// Webhook is the result of get_webhook: never the URL (it can contain a token) and never the secret.
type Webhook struct {
	Set           bool     `json:"set"`
	Events        []string `json:"events"` // empty: all
	Since         string   `json:"since,omitempty"`
	Waiting       uint32   `json:"waiting"`
	Failed        uint32   `json:"failed_last_day"`
	LastDelivered string   `json:"last_delivered,omitempty"`
	Sender        string   `json:"sender_node,omitempty"`
}

func (t *tools) getWebhook(ctx context.Context, _ none) (Webhook, error) {
	w, err := t.b.Webhook(ctx)
	if err != nil {
		return Webhook{}, err
	}
	return Webhook{Set: w.GetUrl() != "", Events: nonNil(w.GetEvents()), Since: timeText(w.GetSetMs()),
		Waiting: w.GetWaiting(), Failed: w.GetFailed(), LastDelivered: timeText(w.GetLastDeliveredMs()),
		Sender: w.GetSender()}, nil
}

type RevisionInput struct {
	Number uint64 `json:"number" jsonschema:"the number of the revision"`
}

// RevisionDetail is the result of get_revision.
type RevisionDetail struct {
	Revision
	AuthorID   string   `json:"author_user_id"`
	Operations []string `json:"operations"`
	Undo       []string `json:"undo"` // the operations of a rollback (reversible only)
}

func (t *tools) getRevision(ctx context.Context, in RevisionInput) (RevisionDetail, error) {
	r, err := t.b.Revision(ctx, in.Number)
	if err != nil {
		return RevisionDetail{}, err
	}
	names := t.b.Names(ctx)
	out := RevisionDetail{Revision: revision(r), AuthorID: r.GetAuthorUserId(), Operations: []string{}, Undo: []string{}}
	for _, op := range r.GetOperations() {
		out.Operations = append(out.Operations, textsafe.Clean(admin.OpText(redactOp(op, t.o.Show), names)))
	}
	for _, op := range r.GetUndo() {
		out.Undo = append(out.Undo, textsafe.Clean(admin.OpText(redactOp(op, t.o.Show), names)))
	}
	return out, nil
}

// OwnDocument is a document for the user of the session.
type OwnDocument struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Title      string `json:"title"`
	Hash       string `json:"hash"`
	Deadline   string `json:"deadline,omitempty"` // the end of the grace period; empty: not required
	Restricted bool   `json:"restricted,omitempty"`
	Accepted   string `json:"accepted,omitempty"` // the acceptance of the current version; empty: not accepted
}

type OwnDocuments struct {
	Documents []OwnDocument `json:"documents"`
}

func (t *tools) listOwnDocuments(ctx context.Context, _ none) (OwnDocuments, error) {
	ds, err := t.b.OwnDocuments(ctx)
	if err != nil {
		return OwnDocuments{}, err
	}
	out := OwnDocuments{Documents: []OwnDocument{}}
	for _, d := range ds {
		out.Documents = append(out.Documents, OwnDocument{ID: d.GetDocumentId(), Type: d.GetType(),
			Title: textsafe.Clean(d.GetTitle()), Hash: hex.EncodeToString(d.GetHash()), Deadline: timeText(d.GetDeadlineMs()),
			Restricted: d.GetRestricted(), Accepted: timeText(d.GetAcceptedMs())})
	}
	return out, nil
}

type OwnCredential struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name,omitempty"` // of a passkey
	Created string `json:"created,omitempty"`
}

type OwnCredentials struct {
	Credentials []OwnCredential `json:"credentials"`
}

func (t *tools) listOwnCredentials(ctx context.Context, _ none) (OwnCredentials, error) {
	cs, err := t.b.OwnCredentials(ctx)
	if err != nil {
		return OwnCredentials{}, err
	}
	out := OwnCredentials{Credentials: []OwnCredential{}}
	for _, c := range cs {
		out.Credentials = append(out.Credentials, OwnCredential{ID: c.GetId(), Type: c.GetType(),
			Name: textsafe.Clean(c.GetName()), Created: timeText(c.GetCreatedMs())})
	}
	return out, nil
}

// BackupRecord is an upload or a check of a backup target.
type BackupRecord struct {
	Kind     string `json:"kind"`
	Result   string `json:"result"`
	Reason   string `json:"reason,omitempty"`
	Revision uint64 `json:"revision,omitempty"`
	Index    uint64 `json:"last_index,omitempty"`
	Time     string `json:"time"`
	Node     string `json:"node"`
	Object   string `json:"object,omitempty"`
	Size     uint64 `json:"size,omitempty"`
}

// BackupTarget is a target of the automatic backups: the location in clear, never the secret.
type BackupTarget struct {
	Name         string        `json:"name"`
	Location     string        `json:"location"`
	State        string        `json:"state"`
	HasSecret    bool          `json:"has_secret"`
	Pending      string        `json:"pending_location,omitempty"`
	PendingUntil string        `json:"pending_until,omitempty"`
	PendingBy    string        `json:"pending_change_set,omitempty"`
	LastGood     *BackupRecord `json:"newest_good_backup,omitempty"`
	Last         *BackupRecord `json:"last_upload,omitempty"`
	LastCheck    *BackupRecord `json:"last_check,omitempty"`
	Warnings     []string      `json:"warnings,omitempty"`
}

// BackupStatus is the result of backup_status.
type BackupStatus struct {
	Enabled            bool           `json:"enabled"`
	Interval           string         `json:"interval"`
	MaxAge             string         `json:"max_age"`
	Waiting            string         `json:"waiting_time"`
	Recipients         []string       `json:"recipients"`
	RecipientsPending  string         `json:"new_recipients_wait_until,omitempty"`
	RecipientsPrevious []string       `json:"recipients_before,omitempty"`
	Targets            []BackupTarget `json:"targets"`
	Warnings           []string       `json:"warnings,omitempty"`
	Keys               []BackupKey    `json:"keys,omitempty"` // release 0.40 (plan 47 §7.4)
}

// BackupKey is the holder of a backup recipient and its last proof (plan 47 §7.4); not the challenge (for its holder).
type BackupKey struct {
	Recipient   string `json:"recipient"`
	Holder      string `json:"holder,omitempty"`
	AttestedMs  string `json:"attested_ms,omitempty"`  // the time of the last proof
	ChallengeMs string `json:"challenge_ms,omitempty"` // the time of the last challenge
	Due         bool   `json:"due,omitempty"`
}

func backupRecord(r *apiv1.BackupRecordInfo) *BackupRecord {
	if r == nil {
		return nil
	}
	return &BackupRecord{Kind: r.GetKind(), Result: r.GetResult(), Reason: r.GetReason(), Revision: r.GetRevision(),
		Index: r.GetLastIndex(), Time: timeText(r.GetTimeMs()), Node: r.GetNodeId(), Object: textsafe.Clean(r.GetObject()),
		Size: r.GetSize()}
}

func (t *tools) backupStatus(ctx context.Context, _ none) (BackupStatus, error) {
	st, err := t.b.BackupStatus(ctx)
	if err != nil {
		return BackupStatus{}, err
	}
	d := func(ms int64) string { return (time.Duration(ms) * time.Millisecond).String() }
	out := BackupStatus{Enabled: st.GetEnabled(), Interval: d(st.GetIntervalMs()), MaxAge: d(st.GetMaxAgeMs()),
		Waiting: d(st.GetWaitingMs()), Recipients: nonNil(st.GetRecipients()), RecipientsPending: timeText(st.GetRecipientsPendingUntilMs()),
		RecipientsPrevious: st.GetRecipientsPrevious(), Warnings: st.GetWarnings(), Targets: []BackupTarget{}}
	for _, ts := range st.GetTargets() {
		v := ts.GetTarget()
		if v == nil {
			v = ts.GetPending()
		}
		bt := BackupTarget{Name: v.GetName(), Location: admin.TargetLocation(v), State: ts.GetState(), HasSecret: ts.GetHasSecret(),
			PendingUntil: timeText(ts.GetPendingUntilMs()), PendingBy: ts.GetPendingChangeSetId(), LastGood: backupRecord(ts.GetLastGood()),
			Last: backupRecord(ts.GetLast()), LastCheck: backupRecord(ts.GetLastCheck()), Warnings: ts.GetWarnings()}
		if p := ts.GetPending(); p != nil {
			bt.Pending = admin.TargetLocation(p)
		}
		out.Targets = append(out.Targets, bt)
	}
	for _, k := range st.GetKeys() {
		out.Keys = append(out.Keys, BackupKey{Recipient: k.GetRecipient(), Holder: k.GetHolder(),
			AttestedMs: timeText(k.GetAttestedMs()), ChallengeMs: timeText(k.GetChallengeMs()), Due: k.GetDue()})
	}
	return out, nil
}

// ApprovalRequirement is one class of approvals_status.
type ApprovalRequirement struct {
	Class          string `json:"class"`
	StepUp         string `json:"step_up"`
	Approvers      uint32 `json:"approvers"`
	ApproverRole   string `json:"approver_role"`
	ApproverStepUp string `json:"approver_step_up"`
}

// ApprovalsStatus is the result of approvals_status.
type ApprovalsStatus struct {
	Classes         []ApprovalRequirement `json:"classes"`
	Waiting         string                `json:"waiting_time_of_a_lowering"`
	Lowering        []ApprovalRequirement `json:"lowering_that_waits,omitempty"`
	LoweringWaiting string                `json:"lowering_waiting_time,omitempty"`
	LoweringUntil   string                `json:"lowering_applies_at,omitempty"`
	LoweringBy      string                `json:"lowering_change_set,omitempty"`
	Problems        []string              `json:"problems,omitempty"`
	CanChange       bool                  `json:"can_change"`
}

func approvalClasses(t *raftv1.ApprovalRequirements) []ApprovalRequirement {
	var out []ApprovalRequirement
	for _, name := range admin.ApprovalClasses {
		q := admin.ApprovalClass(t, name)
		out = append(out, ApprovalRequirement{Class: name, StepUp: q.GetStepUp(), Approvers: q.GetApprovers(),
			ApproverRole: q.GetApproverRole(), ApproverStepUp: q.GetApproverStepUp()})
	}
	return out
}

func (t *tools) approvalsStatus(ctx context.Context, _ none) (ApprovalsStatus, error) {
	st, err := t.b.Approvals(ctx)
	if err != nil {
		return ApprovalsStatus{}, err
	}
	d := func(ms int64) string { return (time.Duration(ms) * time.Millisecond).String() }
	out := ApprovalsStatus{Classes: approvalClasses(st.GetActive()), Waiting: d(st.GetActive().GetWaitingMs()),
		Problems: st.GetProblems(), CanChange: st.GetEnabled()}
	if p := st.GetPending(); p != nil {
		out.Lowering, out.LoweringWaiting = approvalClasses(p), d(p.GetWaitingMs())
		out.LoweringUntil, out.LoweringBy = timeText(st.GetPendingUntilMs()), st.GetPendingChangeSetId()
	}
	return out, nil
}
