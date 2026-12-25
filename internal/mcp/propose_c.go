package mcp

// Plan 55 step d, area C (§7): the proposals of the policy and the routing, of the changes and the network
// configuration, the debug mode (only smaller: off), the documents, and the reads of a change set, the proposers and
// the export of the consent records.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/textsafe"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/encoding/protojson"
)

// backendC are the functions of the Backend for area C.
type backendC interface {
	ChangeSet(ctx context.Context, id string) (*apiv1.GetChangeSetResponse, error)
	Proposers(ctx context.Context) ([]*apiv1.Proposer, error)
}

const day = 24 * time.Hour

// addAreaC adds the tools of area C.
func addAreaC(s *mcp.Server, t *tools) {
	addRead(s, "get_change_set", "One change set (the same as `magrathea change show`): its state, author, origin (not"+
		" verified), base revision, expiry, the operations, the review that Magrathea calculated, the approvals, and the"+
		" hash and object types of a network document."+untrusted, t.getChangeSet)
	addRead(s, "list_proposers", "The proposers of the network (the CI jobs that propose network documents):"+
		" the name, the ID, the object types, who made it, and active, expired or revoked. Never the token.",
		t.listProposers)
	addRead(s, "consent_export", "The records of a document for a check by a third party (the same as `magrathea admin"+
		" consent export`): JSON or CSV, with the hashes, the signed acceptances and the device keys."+untrusted,
		t.consentExport)
	addPropose(s, t, "propose_rollout_continue", "Propose to continue a halted staged rollout: the configuration goes"+
		" to all hosts."+proposeNote, false, t.proposeRolloutContinue)
	addPropose(s, t, "propose_exit_node_remove", "Propose the removal of an exit node."+proposeNote, true,
		t.proposeExitNodeRemove)
	addPropose(s, t, "propose_path_reports", "Propose the path reports of the devices on or off, and how long the"+
		" network keeps the paths."+proposeNote, false, t.proposePathReports)
	addPropose(s, t, "propose_unmanaged_gate", "Propose the gate of unmanaged Nebula devices: the longest lifetime of"+
		" their certificates, or off (0). Risk critical."+proposeNote, false, t.proposeUnmanagedGate)
	addPropose(s, t, "propose_unmanaged_add", "Propose an unmanaged Nebula device (for example Mobile Nebula) with its"+
		" public key, and the authorization of its certificate. The private key stays on the device. After the"+
		" approval, the human gives the certificate to the device (`magrathea admin unmanaged issue`)."+proposeNote, false,
		t.proposeUnmanagedAdd)
	addPropose(s, t, "propose_unmanaged_renew", "Propose a new certificate of an unmanaged device (the authorization;"+
		" the human gives the certificate to the device)."+proposeNote, false, t.proposeUnmanagedRenew)
	addPropose(s, t, "propose_audit_retention", "Propose the retention of the audit log (at least 30 days)."+
		proposeNote, false, t.proposeAuditRetention)
	addPropose(s, t, "propose_webhook_remove", "Propose the removal of the webhook of the network."+proposeNote, true,
		t.proposeWebhookRemove)
	addPropose(s, t, "propose_change_rebase", "Propose the operations of an own change set in conflict again, on the"+
		" current revision (as `magrathea change rebase`). Not for a network document: plan and propose the document"+
		" again."+proposeNote, false, t.proposeChangeRebase)
	addPropose(s, t, "propose_change_rollback", "Propose the rollback of a revision (its undo operations; only a"+
		" reversible revision)."+proposeNote, false, t.proposeChangeRollback)
	addPropose(s, t, "propose_config_manage", "Propose managed object types: only a network document of the"+
		" type changes it; optionally only the documents of some proposers. Risk critical."+proposeNote, false,
		t.proposeConfigManage)
	addPropose(s, t, "propose_config_unmanage", "Propose the end of the managed scope of object types."+proposeNote,
		false, t.proposeConfigUnmanage)
	addPropose(s, t, "propose_proposer_revoke", "Propose the revocation of a proposer: its open proposals end."+
		proposeNote, true, t.proposeProposerRevoke)
	addPropose(s, t, "propose_debug_session_off", "Propose the end of the debug session of a device. (A debug session"+
		" on is not a tool.)"+proposeNote, false, t.proposeDebugSessionOff)
	addPropose(s, t, "propose_reports_service_off", "Propose the end of the request of the reports of a service device:"+
		" the device sends no report, and the server nodes delete its identified values. (The request is"+
		" not a tool.)"+proposeNote, false, t.proposeReportsServiceOff)
	addPropose(s, t, "propose_debug_allowed_off", "Propose no debug sessions in the network: all sessions end. (On is"+
		" not a tool.)"+proposeNote, false, t.proposeDebugAllowedOff)
	addPropose(s, t, "propose_document_put", "Propose a new document (terms, announcement, guest, role, …) or the next"+
		" version of a document (id): the values that the call does not give stay as they are. A debug grant through"+
		" this tool never permits the queries of MCP sessions."+proposeNote, false, t.proposeDocumentPut)
	addPropose(s, t, "propose_document_require", "Propose that a document is required or not, with the grace period."+
		proposeNote, false, t.proposeDocumentRequire)
	addPropose(s, t, "propose_document_retire", "Propose the retirement of a document: nobody accepts it any more."+
		proposeNote, true, t.proposeDocumentRetire)
	addPropose(s, t, "propose_document_enforce", "Propose to enforce a required document now: the grace period ends."+
		proposeNote, false, t.proposeDocumentEnforce)
}

type ChangeSetInput struct {
	ChangeSet string `json:"change_set_id" jsonschema:"the ID of the change set (chg_...)"`
}

// ChangeSetDetail is the result of get_change_set.
type ChangeSetDetail struct {
	ID            string   `json:"id"`
	State         string   `json:"state"`
	Author        string   `json:"author_user_id,omitempty"`
	AuthorLogin   string   `json:"author,omitempty"` // plan 67 B10 (MCP-10): the login, as list_revisions
	Proposer      string   `json:"proposer_id,omitempty"`
	Origin        string   `json:"origin,omitempty"` // not verified
	BaseRevision  uint64   `json:"base_revision"`
	Created       string   `json:"created"`
	Expires       string   `json:"expires"`
	Risk          string   `json:"risk"`
	Review        []string `json:"review"` // calculated by Magrathea
	Operations    []string `json:"operations"`
	Approvals     []string `json:"approvals"` // user IDs (a rejection: "rejected by <ID>")
	DocumentHash  string   `json:"document_hash,omitempty"`
	DocumentTypes []string `json:"document_types,omitempty"`
}

func (t *tools) getChangeSet(ctx context.Context, in ChangeSetInput) (ChangeSetDetail, error) {
	g, err := t.b.ChangeSet(ctx, in.ChangeSet)
	if err != nil {
		return ChangeSetDetail{}, err
	}
	d := admin.Decode(g)
	cs := d.CS
	names := t.b.Names(ctx)
	out := ChangeSetDetail{ID: cs.GetId(), State: strings.ToLower(strings.TrimPrefix(g.GetState().String(), "CHANGE_SET_STATE_")),
		Author: cs.GetAuthorUserId(), AuthorLogin: names[cs.GetAuthorUserId()], Proposer: cs.GetProposerId(), Origin: textsafe.Clean(cs.GetOrigin()),
		BaseRevision: cs.GetBaseRevision(), Created: timeText(cs.GetCreatedMs()), Expires: timeText(cs.GetExpiresMs()),
		Risk: admin.RiskName(g.GetEffects()), Review: admin.ReviewLines(g.GetEffects()), Operations: []string{},
		Approvals: []string{}, DocumentTypes: cs.GetDocumentTypes()}
	if h := cs.GetDocumentHash(); len(h) > 0 {
		out.DocumentHash = fmt.Sprintf("%x", h)
	}
	for _, op := range cs.GetOperations() {
		out.Operations = append(out.Operations, textsafe.Clean(admin.OpText(redactOp(op, t.o.Show), names)))
	}
	for _, ap := range d.Approvals {
		v := ap.GetUserId()
		if ap.GetDecision() == raftv1.Approval_DECISION_REJECT {
			v = "rejected by " + v
		}
		out.Approvals = append(out.Approvals, v)
	}
	return out, nil
}

type ProposerInfo struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Types     []string `json:"types"`
	CreatedBy string   `json:"created_by"`
	Created   string   `json:"created"`
	Expires   string   `json:"expires"`
	Revoked   string   `json:"revoked,omitempty"`
	State     string   `json:"state"` // active, expired or revoked
}

type ProposerList struct {
	Proposers []ProposerInfo `json:"proposers"`
}

func (t *tools) listProposers(ctx context.Context, _ none) (ProposerList, error) {
	ps, err := t.b.Proposers(ctx)
	if err != nil {
		return ProposerList{}, err
	}
	out := ProposerList{Proposers: []ProposerInfo{}}
	for _, p := range ps {
		st := "active"
		switch {
		case p.GetRevokedMs() > 0:
			st = "revoked"
		case p.GetExpiresMs() <= t.o.Now().UnixMilli():
			st = "expired"
		}
		out.Proposers = append(out.Proposers, ProposerInfo{ID: p.GetId(), Name: textsafe.Clean(p.GetName()),
			Types: nonNil(p.GetTypes()), CreatedBy: p.GetCreatedBy(), Created: timeText(p.GetCreatedMs()),
			Expires: timeText(p.GetExpiresMs()), Revoked: timeText(p.GetRevokedMs()), State: st})
	}
	return out, nil
}

type ConsentExportInput struct {
	Document string `json:"document" jsonschema:"the ID of the document (doc_...)"`
	Format   string `json:"format,omitempty" jsonschema:"json (default) or csv" enum:"json,csv"`
}

type ConsentExport struct {
	Format string `json:"format"`
	Data   string `json:"data"`
}

func (t *tools) consentExport(ctx context.Context, in ConsentExportInput) (ConsentExport, error) {
	f := in.Format
	if f == "" {
		f = "json"
	}
	if f != "json" && f != "csv" {
		return ConsentExport{}, errors.New("the format is json or csv")
	}
	st, err := t.b.DocumentStatus(ctx, in.Document, 0)
	if err != nil {
		return ConsentExport{}, err
	}
	if f == "json" {
		b, err := protojson.MarshalOptions{Multiline: true}.Marshal(st)
		return ConsentExport{Format: f, Data: string(b)}, err
	}
	var buf bytes.Buffer
	err = admin.ConsentCSV(&buf, st)
	return ConsentExport{Format: f, Data: buf.String()}, err
}

func (t *tools) proposeRolloutContinue(ctx context.Context, _ none) ([]*raftv1.Operation, error) {
	r, err := t.b.Rollout(ctx)
	if err != nil {
		return nil, err
	}
	if r.GetState() != "halted" {
		return nil, fmt.Errorf("no halted rollout (state %q)", r.GetState())
	}
	return []*raftv1.Operation{admin.Op(&raftv1.ContinueRollout{StartIndex: r.GetStartIndex()})}, nil
}

type NameInput struct {
	Name string `json:"name" jsonschema:"the name"`
}

func (t *tools) proposeExitNodeRemove(ctx context.Context, in NameInput) ([]*raftv1.Operation, error) {
	l, err := t.b.ExitNodes(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range l.GetExitNodes() {
		if e.GetName() == in.Name {
			return []*raftv1.Operation{admin.Op(&raftv1.DeleteExitNode{Id: e.GetId()})}, nil
		}
	}
	return nil, notFound("exit node", in.Name, "list_exit_nodes", "exit nodes")
}

type PathReportsInput struct {
	On           bool `json:"on" jsonschema:"the devices report their paths"`
	HistoryHours int  `json:"history_hours,omitempty" jsonschema:"keep the paths for this many hours (0: only the current paths; at most 168)"`
}

func (t *tools) proposePathReports(_ context.Context, in PathReportsInput) ([]*raftv1.Operation, error) {
	if in.HistoryHours < 0 || in.HistoryHours > 168 {
		return nil, errors.New("history_hours is 0 to 168")
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetPathReports{On: in.On,
		HistoryMs: (time.Duration(in.HistoryHours) * time.Hour).Milliseconds()})}, nil
}

type UnmanagedGateInput struct {
	MaxLifetimeDays int `json:"max_lifetime_days" jsonschema:"the longest lifetime of the certificate of an unmanaged device in days (0: off, no unmanaged devices)"`
}

func (t *tools) proposeUnmanagedGate(_ context.Context, in UnmanagedGateInput) ([]*raftv1.Operation, error) {
	if in.MaxLifetimeDays < 0 {
		return nil, errors.New("max_lifetime_days is 0 (off) or more")
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetUnmanagedClients{
		MaxLifetimeMs: (time.Duration(in.MaxLifetimeDays) * day).Milliseconds()})}, nil
}

type UnmanagedAddInput struct {
	Name         string `json:"name" jsonschema:"the name of the device"`
	User         string `json:"user,omitempty" jsonschema:"the login of the owner"`
	Profile      string `json:"profile,omitempty" jsonschema:"the profile of the device instead of a user"`
	Pubkey       string `json:"pubkey" jsonschema:"the Nebula X25519 public key of the device in PEM (for example device.pub of Mobile Nebula)"`
	LifetimeDays int    `json:"lifetime_days,omitempty" jsonschema:"the lifetime of the certificate in days (default 30; at most the gate)"`
}

// lifetime is the lifetime of the certificate of an unmanaged device (default 30 days).
func lifetime(days int) (int64, error) {
	if days < 0 {
		return 0, errors.New("lifetime_days is more than 0")
	}
	if days == 0 {
		days = 30
	}
	return (time.Duration(days) * day).Milliseconds(), nil
}

func (t *tools) proposeUnmanagedAdd(ctx context.Context, in UnmanagedAddInput) ([]*raftv1.Operation, error) {
	if in.Name == "" || (in.User == "") == (in.Profile == "") {
		return nil, errors.New("a name, and exactly one of user and profile")
	}
	life, err := lifetime(in.LifetimeDays)
	if err != nil {
		return nil, err
	}
	pub, _, curve, err := cert.UnmarshalPublicKeyFromPEM([]byte(strings.TrimSpace(in.Pubkey) + "\n"))
	if err != nil || curve != cert.Curve_CURVE25519 {
		return nil, errors.New("pubkey: a Nebula X25519 public key in PEM (the private key stays on the device)")
	}
	op := &raftv1.AddUnmanagedDevice{Name: in.Name, NebulaPubkey: pub, LifetimeMs: life}
	if op.DeviceId, err = t.b.NewID(ids.Device); err != nil {
		return nil, err
	}
	if in.User != "" {
		if op.OwnerUserId, err = t.b.UserID(ctx, in.User); err != nil {
			return nil, err
		}
	} else {
		p, err := t.b.Profile(ctx, in.Profile)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, notFound("profile", in.Profile, "list_profiles", "profiles")
		}
		op.OwnerProfileId = p.GetId()
	}
	return []*raftv1.Operation{admin.Op(op), admin.Op(&raftv1.AuthorizeUnmanagedCertificate{DeviceId: op.DeviceId,
		LifetimeMs: life})}, nil
}

type UnmanagedRenewInput struct {
	Device       string `json:"device" jsonschema:"the name of the unmanaged device"`
	LifetimeDays int    `json:"lifetime_days,omitempty" jsonschema:"the lifetime of the certificate in days (default 30; at most the gate)"`
}

func (t *tools) proposeUnmanagedRenew(ctx context.Context, in UnmanagedRenewInput) ([]*raftv1.Operation, error) {
	life, err := lifetime(in.LifetimeDays)
	if err != nil {
		return nil, err
	}
	d, err := t.b.Device(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.AuthorizeUnmanagedCertificate{DeviceId: d.GetId(), LifetimeMs: life})}, nil
}

type RetentionInput struct {
	Days int `json:"days" jsonschema:"the retention of the audit log in days (at least 30)"`
}

func (t *tools) proposeAuditRetention(_ context.Context, in RetentionInput) ([]*raftv1.Operation, error) {
	if in.Days < 30 {
		return nil, errors.New("the retention of the audit log is at least 30 days")
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetAuditRetention{
		RetentionMs: (time.Duration(in.Days) * day).Milliseconds()})}, nil
}

func (t *tools) proposeWebhookRemove(context.Context, none) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetWebhook{Remove: true})}, nil
}

// proposeChangeRebase is change rebase: the operations of an own change set in conflict on the current revision. The
// new proposal has the origin of MCP (addPropose): its approval needs the step-up for this change set.
func (t *tools) proposeChangeRebase(ctx context.Context, in ChangeSetInput) ([]*raftv1.Operation, error) {
	g, err := t.b.ChangeSet(ctx, in.ChangeSet)
	if err != nil {
		return nil, err
	}
	if g.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT {
		return nil, fmt.Errorf("change set %s is %s, not in conflict", in.ChangeSet,
			strings.ToLower(strings.TrimPrefix(g.GetState().String(), "CHANGE_SET_STATE_")))
	}
	d := admin.Decode(g)
	who, err := t.b.WhoAmI(ctx)
	if err != nil {
		return nil, err
	}
	if d.CS.GetAuthorUserId() != who.GetUserId() {
		return nil, errors.New("only the author can rebase a change set")
	}
	if len(d.CS.GetDocumentHash()) > 0 { // S-189
		return nil, errors.New("a change set of a network document is not rebased: the user plans and proposes the " +
			"document again (magrathea config propose -replace)")
	}
	if err := checkCopied(d.CS.GetOperations()); err != nil {
		return nil, err
	}
	return d.CS.GetOperations(), nil
}

type RollbackInput struct {
	Revision uint64 `json:"revision" jsonschema:"the number of the revision to revert"`
}

func (t *tools) proposeChangeRollback(ctx context.Context, in RollbackInput) ([]*raftv1.Operation, error) {
	r, err := t.b.Revision(ctx, in.Revision)
	if err != nil {
		return nil, err
	}
	if in.Revision == 0 || !r.GetReversible() {
		return nil, fmt.Errorf("revision %d can not be reverted (an operation has no inverse: a deletion, a revocation,"+
			" an approval, a new user or profile)", in.Revision)
	}
	if err := checkCopied(r.GetUndo()); err != nil {
		return nil, err
	}
	return r.GetUndo(), nil
}

type ManageInput struct {
	Types []string `json:"types" jsonschema:"the object types of the network document"`
	Only  []string `json:"only,omitempty" jsonschema:"only the documents of these proposers (names); empty: each author"`
}

func (t *tools) proposeConfigManage(ctx context.Context, in ManageInput) ([]*raftv1.Operation, error) {
	return t.managedScopes(ctx, in.Types, in.Only, true)
}

type UnmanageInput struct {
	Types []string `json:"types" jsonschema:"the object types of the network document"`
}

func (t *tools) proposeConfigUnmanage(ctx context.Context, in UnmanageInput) ([]*raftv1.Operation, error) {
	return t.managedScopes(ctx, in.Types, nil, false)
}

// managedScopes is config manage|unmanage: the current scopes with the types changed.
func (t *tools) managedScopes(ctx context.Context, types, only []string, manage bool) ([]*raftv1.Operation, error) {
	if len(types) == 0 {
		return nil, errors.New("at least one object type")
	}
	for _, ty := range types {
		if !slices.Contains(netdoc.Types, ty) {
			return nil, fmt.Errorf("object type %q (%s)", ty, strings.Join(netdoc.Types, ", "))
		}
	}
	r, err := t.b.ConfigStatus(ctx)
	if err != nil {
		return nil, err
	}
	scopes := map[string][]string{}
	for _, m := range r.GetManaged() {
		scopes[m.GetType()] = m.GetProposerIds()
	}
	var pids []string
	if len(only) > 0 {
		ps, err := t.b.Proposers(ctx)
		if err != nil {
			return nil, err
		}
		for _, name := range only {
			i := slices.IndexFunc(ps, func(p *apiv1.Proposer) bool { return p.GetName() == name && p.GetRevokedMs() == 0 })
			if i < 0 {
				return nil, notFound("active proposer", name, "list_proposers", "proposers")
			}
			pids = append(pids, ps[i].GetId())
		}
	}
	for _, ty := range types {
		if manage {
			scopes[ty] = pids
		} else {
			delete(scopes, ty)
		}
	}
	op := &raftv1.SetManagedScopes{}
	for _, ty := range slices.Sorted(maps.Keys(scopes)) {
		op.Scopes = append(op.Scopes, &raftv1.ManagedScope{Type: ty, ProposerIds: scopes[ty]})
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type ProposerInput struct {
	Proposer string `json:"proposer" jsonschema:"the name or the ID of the proposer"`
}

func (t *tools) proposeProposerRevoke(ctx context.Context, in ProposerInput) ([]*raftv1.Operation, error) {
	id := in.Proposer
	if !ids.Valid(ids.Proposer, id) {
		ps, err := t.b.Proposers(ctx)
		if err != nil {
			return nil, err
		}
		id = ""
		for _, p := range ps {
			if p.GetName() == in.Proposer && p.GetRevokedMs() == 0 {
				id = p.GetId()
			}
		}
		if id == "" {
			return nil, notFound("active proposer", in.Proposer, "list_proposers", "proposers")
		}
	}
	return []*raftv1.Operation{admin.Op(&raftv1.RevokeProposer{ProposerId: id})}, nil
}

type DeviceInput struct {
	Device string `json:"device" jsonschema:"the name of the device"`
}

func (t *tools) proposeDebugSessionOff(ctx context.Context, in DeviceInput) ([]*raftv1.Operation, error) {
	d, err := t.b.Device(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetDebugSession{DeviceId: d.GetId()})}, nil
}

func (t *tools) proposeReportsServiceOff(ctx context.Context, in DeviceInput) ([]*raftv1.Operation, error) {
	d, err := t.b.Device(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetServiceReporting{DeviceId: d.GetId()})}, nil
}

func (t *tools) proposeDebugAllowedOff(context.Context, none) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.SetDebugAllowed{Allowed: false})}, nil
}

// DocumentPutInput is admin document put. It has no field mcp: a debug grant of MCP does not permit the queries of
// MCP sessions (the guard rails of MCP, plan 11, plan 55 §3); a next version keeps the current value.
type DocumentPutInput struct {
	ID              string   `json:"id,omitempty" jsonschema:"the document (doc_...) of the next version; empty: a new document"`
	Type            string   `json:"type,omitempty" jsonschema:"terms (default for a new one), announcement, guest, privacy, exit-notice, debug-grant, reporting, carrier, locked-settings, role, access-review, break-glass, device-approval or backup-key" enum:"terms,announcement,guest,privacy,exit-notice,debug-grant,reporting,carrier,locked-settings,role,access-review,break-glass,device-approval,backup-key"`
	Title           string   `json:"title,omitempty" jsonschema:"the title (one line, at most 120 bytes)"`
	Text            string   `json:"text,omitempty" jsonschema:"the text (plain text, at most 32 KiB)"`
	Target          string   `json:"target,omitempty" jsonschema:"network (default for a new one), group:<name> or role:<role>"`
	Required        *bool    `json:"required,omitempty" jsonschema:"a missing acceptance restricts the devices after the grace period"`
	GraceDays       *int     `json:"grace_days,omitempty" jsonschema:"the grace period in days (1 to 90; default 14 for a new one)"`
	ValidDays       *int     `json:"valid_days,omitempty" jsonschema:"an acceptance ends after this many days (0: no end); access-review and backup-key: the period"`
	DisplayForHours *int     `json:"display_for_hours,omitempty" jsonschema:"announcement: show it for this many hours from now (0: no end)"`
	MaxSessionHours *int     `json:"max_session_hours,omitempty" jsonschema:"debug-grant: the longest session of an admin (0: 2 hours; at most 24)"`
	Scopes          []string `json:"scopes,omitempty" jsonschema:"debug-grant: the scopes (empty: state, network)"`
	PauseHours      *int     `json:"pause_hours,omitempty" jsonschema:"debug-grant: no session of an admin after the end by the user (0: 24 hours)"`
	// Plan 65 §5: the new limits of a debug grant.
	NoSessionEnd *bool  `json:"no_session_end,omitempty" jsonschema:"debug-grant: a session of an admin without an end, until the end of the grant (critical; not the scope logs)"`
	NoUserEnd    *bool  `json:"no_user_end,omitempty" jsonschema:"debug-grant: the user can not end a session of an admin; only the withdrawal of the grant ends it (critical)"`
	End          string `json:"end,omitempty" jsonschema:"debug-grant and reporting: the end of the grant: a date (2027-12-31) or a time from now (90d)"`
	// Plan 65 §3.3: the settings of a reporting grant (no field mcp: the guard rails of MCP).
	Classes       string `json:"classes,omitempty" jsonschema:"reporting: the classes, separated by commas: name[:identified|anonymous][:retention], for example health,services:anonymous:30d (health, services, peer-kinds, peers)"`
	ReportMinutes *int   `json:"report_interval_minutes,omitempty" jsonschema:"reporting: the interval of the reports in minutes (0: 15; 5 to 1440)"`
	ReportKiB     *int   `json:"report_size_kib,omitempty" jsonschema:"reporting: the largest report in KiB (0: 16; 4 to 64)"`
	MinGroup      *int   `json:"min_group,omitempty" jsonschema:"reporting: the minimum group size of the statistics, in users (0: 5; 2 to 1000)"`
	Viewers       *bool  `json:"viewers,omitempty" jsonschema:"reporting: the role viewer reads the statistics too"`
	// Plan 60 §4: the attachments of an announcement (a person approves; only owners).
	Attachments   []AttachmentInput `json:"attachments,omitempty" jsonschema:"announcement: at most 4 attachments; a next version without this field keeps the current ones"`
	NoAttachments bool              `json:"no_attachments,omitempty" jsonschema:"the next version has no attachments"`
}

// AttachmentInput is one attachment of a document (plan 60 §3.1).
type AttachmentInput struct {
	Type  string `json:"type" jsonschema:"ca-certificate" enum:"ca-certificate"`
	Label string `json:"label,omitempty" jsonschema:"the label (at most 60 characters; default: CA certificate)"`
	PEM   string `json:"pem" jsonschema:"the PEM text of one CA certificate"`
}

func hours(p *int, unit time.Duration) int64 {
	if p == nil {
		return 0
	}
	return (time.Duration(*p) * unit).Milliseconds()
}

func (t *tools) proposeDocumentPut(ctx context.Context, in DocumentPutInput) ([]*raftv1.Operation, error) {
	set := map[string]bool{"type": in.Type != "", "title": in.Title != "", "target": in.Target != "",
		"required": in.Required != nil, "grace": in.GraceDays != nil, "valid": in.ValidDays != nil,
		"display-for": in.DisplayForHours != nil, "text-file": in.Text != "", "max-session": in.MaxSessionHours != nil,
		"scope": in.Scopes != nil, "pause": in.PauseHours != nil, "attach": in.Attachments != nil,
		"no-session-end": in.NoSessionEnd != nil, "no-user-end": in.NoUserEnd != nil, "end": in.End != "",
		"no-attachments": in.NoAttachments, "class": in.Classes != "", "report-interval": in.ReportMinutes != nil,
		"report-size": in.ReportKiB != nil, "min-group": in.MinGroup != nil, "viewers": in.Viewers != nil,
		"mcp": true} // S-285: a grant of MCP never permits MCP sessions (plan 11), also not a next version
	var cur *apiv1.Document
	if in.ID != "" {
		st, err := t.b.DocumentStatus(ctx, in.ID, 0)
		if err != nil {
			return nil, err
		}
		cur = st.GetDocument()
	}
	if in.Title == "" && in.ID == "" {
		return nil, errors.New("a new document needs a title")
	}
	typ, target, grace := in.Type, in.Target, consent.DefaultGrace.Milliseconds()
	if typ == "" {
		typ = consent.TypeTerms
	}
	if target == "" {
		target = "network"
	}
	if in.GraceDays != nil {
		grace = hours(in.GraceDays, day)
	}
	if in.Text == "" && cur == nil && admin.DocumentNeedsText(typ) {
		return nil, fmt.Errorf("a document of the type %s needs its text", typ)
	}
	grant := typ == consent.TypeDebugGrant || (in.Type == "" && cur.GetType() == consent.TypeDebugGrant)
	reporting := typ == consent.TypeReporting || (in.Type == "" && cur.GetType() == consent.TypeReporting)
	id := in.ID
	if id == "" {
		var err error
		if id, err = t.b.NewID(ids.Document); err != nil {
			return nil, err
		}
	}
	op := &raftv1.PutDocument{DocumentId: id, Type: typ, Title: in.Title, Text: in.Text, Target: target,
		Required: in.Required != nil && *in.Required, GraceMs: grace, AcceptValidMs: hours(in.ValidDays, day)}
	if in.DisplayForHours != nil && *in.DisplayForHours > 0 {
		op.DisplayUntilMs = t.o.Now().Add(time.Duration(*in.DisplayForHours) * time.Hour).UnixMilli()
	}
	if grant {
		op.DebugGrant = &signv1.DebugGrant{MaxSessionMs: hours(in.MaxSessionHours, time.Hour), Scopes: in.Scopes,
			PauseMs: hours(in.PauseHours, time.Hour), NoSessionEnd: in.NoSessionEnd != nil && *in.NoSessionEnd,
			NoUserEnd: in.NoUserEnd != nil && *in.NoUserEnd}
		if in.End != "" {
			end, err := devservice.ParseUntil(in.End, t.o.Now())
			if err != nil {
				return nil, errors.New("end: a date (2027-12-31) or a time from now (90d)")
			}
			op.DebugGrant.EndMs = end.UnixMilli()
		}
	}
	if reporting {
		classes, err := admin.ParseReportingClasses(in.Classes)
		if err != nil {
			return nil, fmt.Errorf("classes: %w", err)
		}
		bounded := func(p *int, limit int) (uint32, error) {
			if p == nil {
				return 0, nil
			}
			if *p < 0 || *p > limit {
				return 0, fmt.Errorf("a value from 0 to %d", limit)
			}
			return uint32(*p), nil // #nosec G115 -- bounded above
		}
		size, err := bounded(in.ReportKiB, consent.MaxReportBytes>>10)
		if err != nil {
			return nil, fmt.Errorf("report_size_kib: %w", err)
		}
		group, err := bounded(in.MinGroup, consent.MaxMinGroup)
		if err != nil {
			return nil, fmt.Errorf("min_group: %w", err)
		}
		op.Reporting = &signv1.ReportingGrant{Classes: classes, IntervalMs: hours(in.ReportMinutes, time.Minute),
			MaxReportBytes: size << 10, MinGroup: group, Viewers: in.Viewers != nil && *in.Viewers}
		if in.End != "" {
			end, err := devservice.ParseUntil(in.End, t.o.Now())
			if err != nil {
				return nil, errors.New("end: a date (2027-12-31) or a time from now (90d)")
			}
			op.Reporting.EndMs = end.UnixMilli()
		}
	}
	if in.NoAttachments && len(in.Attachments) > 0 {
		return nil, errors.New("give no_attachments or attachments, not both")
	}
	for i, a := range in.Attachments {
		att, err := admin.ReadAttachment(a.Type, []byte(a.PEM), a.Label)
		if err != nil {
			return nil, fmt.Errorf("attachment %d: %w", i+1, err)
		}
		op.Attachments = append(op.Attachments, att)
	}
	if cur != nil {
		admin.MergeDocument(op, cur, set)
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type DocumentRequireInput struct {
	Document  string `json:"document" jsonschema:"the ID of the document (doc_...)"`
	Required  bool   `json:"required" jsonschema:"required (true) or not"`
	GraceDays int    `json:"grace_days,omitempty" jsonschema:"the grace period in days (1 to 90; default 14)"`
}

func (t *tools) proposeDocumentRequire(_ context.Context, in DocumentRequireInput) ([]*raftv1.Operation, error) {
	grace := consent.DefaultGrace.Milliseconds()
	if in.GraceDays != 0 {
		grace = (time.Duration(in.GraceDays) * day).Milliseconds()
	}
	return []*raftv1.Operation{admin.Op(&raftv1.SetDocumentRequired{DocumentId: in.Document, Required: in.Required,
		GraceMs: grace})}, nil
}

type DocumentInput struct {
	Document string `json:"document" jsonschema:"the ID of the document (doc_...)"`
}

func (t *tools) proposeDocumentRetire(_ context.Context, in DocumentInput) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.RetireDocument{DocumentId: in.Document})}, nil
}

func (t *tools) proposeDocumentEnforce(_ context.Context, in DocumentInput) ([]*raftv1.Operation, error) {
	return []*raftv1.Operation{admin.Op(&raftv1.EnforceDocument{DocumentId: in.Document})}, nil
}
