package fsm

// The approval requirements of each risk class (plan 50, ADR-0079): a table in the state, as a ratchet. A stronger
// or equal table applies at once; a weaker one (a lowering) waits for the waiting time in pending_activations, and
// each active owner or admin can cancel it alone. Without a table, the rules of plans/19 and the step-up settings
// (questions 133 and 141) apply: ApprovalTable gives them as a table.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/hookevent"
	"google.golang.org/protobuf/proto"
)

// featureApprovals: the legacy step-up operations change the table (a lowering waits), and the guards against a
// lock-out (plan 50 §5). Operations 88 and 89 have their own gates (op/88, op/89).
const featureApprovals = "check/approval-requirements"

// The webhook kinds of the approval requirements (plan 50 §4; the gate check/approval-requirements).
const (
	EventApprovalsLoweringPending   = hookevent.ApprovalsLoweringPending
	EventApprovalsLoweringActive    = hookevent.ApprovalsLoweringActive
	EventApprovalsLoweringCancelled = hookevent.ApprovalsLoweringCancelled
)

// The step-up values, weak to strong (plan 50 §2).
const (
	StepUpNone       = "none"
	StepUpLogin      = "login"
	StepUpEachChange = "each-change"
	StepUpPasskey    = "passkey"
)

// The approver roles.
const (
	ApproverAdminOrOwner = "admin-or-owner"
	ApproverOwner        = "owner"
)

// The waiting time of a lowering (plan 50 §7, question 402).
const (
	DefaultApprovalWaiting = 72 * time.Hour
	minApprovalWaiting     = 24 * time.Hour
	maxApprovalWaiting     = 30 * 24 * time.Hour
	maxApprovers           = 2
	// pendingApprovals is the object type of a lowering that waits in pending_activations.
	pendingApprovals = "approvals"
)

var stepUpOrder = map[string]int{StepUpNone: 0, StepUpLogin: 1, StepUpEachChange: 2, StepUpPasskey: 3}

var roleOrder = map[string]int{ApproverAdminOrOwner: 0, ApproverOwner: 1}

// riskClasses are the classes in order.
var riskClasses = []Risk{RiskLow, RiskMedium, RiskHigh, RiskCritical}

// floorRequirement is the rule of plans/19 for a class: the floor of the table. The approver at high and critical
// is conditional: only when the network has two or more active owners and admins (as today).
func floorRequirement(r Risk) *raftv1.ApprovalRequirement {
	q := &raftv1.ApprovalRequirement{StepUp: StepUpLogin, ApproverRole: ApproverAdminOrOwner, ApproverStepUp: StepUpLogin}
	switch r {
	case RiskLow:
		q.StepUp, q.ApproverStepUp = StepUpNone, StepUpNone
	case RiskHigh, RiskCritical:
		q.Approvers = 1
	}
	return q
}

// FloorTable is the table of plans/19 without the step-up settings.
func FloorTable() *raftv1.ApprovalRequirements {
	return &raftv1.ApprovalRequirements{Low: floorRequirement(RiskLow), Medium: floorRequirement(RiskMedium),
		High: floorRequirement(RiskHigh), Critical: floorRequirement(RiskCritical),
		WaitingMs: DefaultApprovalWaiting.Milliseconds()}
}

// ClassRequirement returns the requirement of class r in t (the floor when t has none).
func ClassRequirement(t *raftv1.ApprovalRequirements, r Risk) *raftv1.ApprovalRequirement {
	var q *raftv1.ApprovalRequirement
	switch r {
	case RiskLow:
		q = t.GetLow()
	case RiskMedium:
		q = t.GetMedium()
	case RiskHigh:
		q = t.GetHigh()
	case RiskCritical:
		q = t.GetCritical()
	}
	if q == nil {
		return floorRequirement(r)
	}
	return q
}

func setClass(t *raftv1.ApprovalRequirements, r Risk, q *raftv1.ApprovalRequirement) {
	switch r {
	case RiskLow:
		t.Low = q
	case RiskMedium:
		t.Medium = q
	case RiskHigh:
		t.High = q
	case RiskCritical:
		t.Critical = q
	}
}

// normalTable fills the missing classes with the floor and the waiting time with its default.
func normalTable(t *raftv1.ApprovalRequirements) *raftv1.ApprovalRequirements {
	out := &raftv1.ApprovalRequirements{WaitingMs: t.GetWaitingMs()}
	if out.WaitingMs == 0 {
		out.WaitingMs = DefaultApprovalWaiting.Milliseconds()
	}
	for _, r := range riskClasses {
		setClass(out, r, proto.Clone(ClassRequirement(t, r)).(*raftv1.ApprovalRequirement))
	}
	return out
}

// legacyTable is the table of the step-up settings (questions 133 and 141) on the floor.
func legacyTable(policy string, each bool) *raftv1.ApprovalRequirements {
	t := FloorTable()
	for _, r := range riskClasses {
		q := ClassRequirement(t, r)
		if each {
			q.StepUp, q.ApproverStepUp = StepUpEachChange, StepUpEachChange
		}
		if passkeyPolicy(policy, r) {
			q.StepUp, q.ApproverStepUp = StepUpPasskey, StepUpPasskey
		}
	}
	return t
}

// ApprovalTable returns the active table of the network: the table in the state, or the table of the step-up
// settings when the network has none.
func ApprovalTable(ctx context.Context, q querier, networkID string) (*raftv1.ApprovalRequirements, error) {
	var raw []byte
	var policy string
	var each bool
	if err := q.QueryRowContext(ctx, `SELECT approval_requirements, step_up_critical, step_up_each_change FROM networks
		WHERE id = ?`, networkID).Scan(&raw, &policy, &each); err != nil {
		return nil, err
	}
	if raw == nil {
		return legacyTable(policy, each), nil
	}
	t := &raftv1.ApprovalRequirements{}
	if err := proto.Unmarshal(raw, t); err != nil {
		return nil, err
	}
	return normalTable(t), nil
}

// PendingLowering returns the lowering that waits (nil: none), with its end and its change set.
func PendingLowering(ctx context.Context, q querier, networkID string) (*raftv1.ApprovalRequirements, int64, string, error) {
	var raw []byte
	var until int64
	var cs string
	err := q.QueryRowContext(ctx, `SELECT value, until_ms, change_set_id FROM pending_activations WHERE network_id = ?
		AND object_type = ? AND object_id = ?`, networkID, pendingApprovals, pendingApprovals).Scan(&raw, &until, &cs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, "", nil
	}
	if err != nil {
		return nil, 0, "", err
	}
	t := &raftv1.ApprovalRequirements{}
	if err := proto.Unmarshal(raw, t); err != nil {
		return nil, 0, "", err
	}
	return normalTable(t), until, cs, nil
}

// checkTable checks the values of a table (plan 50 §2): known values, at most 2 approvers, not weaker than the floor,
// a higher class not weaker than a lower class, the waiting time in its range.
func checkTable(t *raftv1.ApprovalRequirements) error {
	w := time.Duration(t.GetWaitingMs()) * time.Millisecond
	if w < minApprovalWaiting || w > maxApprovalWaiting {
		return fmt.Errorf("the waiting time of a lowering: 24 hours to 30 days")
	}
	var below *raftv1.ApprovalRequirement
	for _, r := range riskClasses {
		q := ClassRequirement(t, r)
		if _, ok := stepUpOrder[q.GetStepUp()]; !ok {
			return fmt.Errorf("%v: step-up %q (none, login, each-change or passkey)", r, q.GetStepUp())
		}
		if _, ok := stepUpOrder[q.GetApproverStepUp()]; !ok {
			return fmt.Errorf("%v: approver step-up %q (none, login, each-change or passkey)", r, q.GetApproverStepUp())
		}
		if _, ok := roleOrder[q.GetApproverRole()]; !ok {
			return fmt.Errorf("%v: approver role %q (admin-or-owner or owner)", r, q.GetApproverRole())
		}
		if q.GetApprovers() > maxApprovers {
			return fmt.Errorf("%v: at most %d approvers", r, maxApprovers)
		}
		if weaker(q, floorRequirement(r)) {
			return fmt.Errorf("%v: weaker than the rules of the class (%s)", r, RequirementText(floorRequirement(r)))
		}
		if below != nil && weaker(q, below) {
			return fmt.Errorf("%v: weaker than the class below it", r)
		}
		below = q
	}
	return nil
}

// weaker reports whether one part of q is weaker than the same part of than.
func weaker(q, than *raftv1.ApprovalRequirement) bool {
	return stepUpOrder[q.GetStepUp()] < stepUpOrder[than.GetStepUp()] ||
		stepUpOrder[q.GetApproverStepUp()] < stepUpOrder[than.GetApproverStepUp()] ||
		q.GetApprovers() < than.GetApprovers() || roleOrder[q.GetApproverRole()] < roleOrder[than.GetApproverRole()]
}

// lowering reports whether next is weaker than cur in one part of one class, or has a shorter waiting time.
func lowering(cur, next *raftv1.ApprovalRequirements) bool {
	if next.GetWaitingMs() < cur.GetWaitingMs() {
		return true
	}
	for _, r := range riskClasses {
		if weaker(ClassRequirement(next, r), ClassRequirement(cur, r)) {
			return true
		}
	}
	return false
}

// weakerParts names the parts of next that are weaker than in cur, for the review of a lowering (S-170).
func weakerParts(cur, next *raftv1.ApprovalRequirements) []string {
	var out []string
	for _, r := range riskClasses {
		q, was := ClassRequirement(next, r), ClassRequirement(cur, r)
		var parts []string
		if stepUpOrder[q.GetStepUp()] < stepUpOrder[was.GetStepUp()] {
			parts = append(parts, fmt.Sprintf("the step-up of the author %s → %s", was.GetStepUp(), q.GetStepUp()))
		}
		if q.GetApprovers() < was.GetApprovers() {
			parts = append(parts, fmt.Sprintf("the approvers %d → %d", was.GetApprovers(), q.GetApprovers()))
		}
		if roleOrder[q.GetApproverRole()] < roleOrder[was.GetApproverRole()] {
			parts = append(parts, fmt.Sprintf("the role of the approvers %s → %s", was.GetApproverRole(), q.GetApproverRole()))
		}
		if stepUpOrder[q.GetApproverStepUp()] < stepUpOrder[was.GetApproverStepUp()] {
			parts = append(parts, fmt.Sprintf("the step-up of the approvers %s → %s", was.GetApproverStepUp(),
				q.GetApproverStepUp()))
		}
		if len(parts) > 0 {
			out = append(out, fmt.Sprintf("%v: %s", r, strings.Join(parts, ", ")))
		}
	}
	if next.GetWaitingMs() < cur.GetWaitingMs() {
		out = append(out, fmt.Sprintf("the waiting time %dh → %dh", cur.GetWaitingMs()/3600_000, next.GetWaitingMs()/3600_000))
	}
	return out
}

// hasPasskey reports whether a class of t needs a passkey.
func hasPasskey(t *raftv1.ApprovalRequirements) bool {
	for _, r := range riskClasses {
		q := ClassRequirement(t, r)
		if q.GetStepUp() == StepUpPasskey || q.GetApproverStepUp() == StepUpPasskey {
			return true
		}
	}
	return false
}

// RequirementText is the requirement in words, for the review ("step-up + a second owner or admin").
func RequirementText(q *raftv1.ApprovalRequirement) string {
	var parts []string
	switch q.GetStepUp() {
	case StepUpNone:
		parts = append(parts, "no step-up")
	case StepUpLogin:
		parts = append(parts, "step-up")
	case StepUpEachChange:
		parts = append(parts, "a step-up for this change")
	case StepUpPasskey:
		parts = append(parts, "a passkey")
	}
	switch {
	case q.GetApprovers() == 1 && q.GetApproverRole() == ApproverOwner:
		parts = append(parts, "a second owner")
	case q.GetApprovers() == 1:
		parts = append(parts, "a second owner or admin")
	case q.GetApprovers() == 2 && q.GetApproverRole() == ApproverOwner:
		parts = append(parts, "two more owners")
	case q.GetApprovers() == 2:
		parts = append(parts, "two more owners or admins")
	}
	if q.GetApprovers() > 0 && q.GetApproverStepUp() != q.GetStepUp() {
		switch q.GetApproverStepUp() {
		case StepUpPasskey:
			parts = append(parts, "their passkey")
		case StepUpEachChange:
			parts = append(parts, "their step-up for this change")
		}
	}
	return strings.Join(parts, " + ")
}

// onlyCancels reports whether ops are only CancelApprovalLowering.
func onlyCancels(ops []*raftv1.Operation) bool {
	for _, op := range ops {
		if _, ok := op.GetOp().(*raftv1.Operation_CancelApprovalLowering); !ok {
			return false
		}
	}
	return len(ops) > 0
}

// tableRequirement is the requirement of a change set of risk r with ops under table t (the table before the change):
// a change set of only CancelApprovalLowering has the floor of medium, so that each owner or admin cancels alone
// (plan 50 §4).
func tableRequirement(t *raftv1.ApprovalRequirements, ops []*raftv1.Operation, r Risk) *raftv1.ApprovalRequirement {
	if onlyCancels(ops) {
		return floorRequirement(RiskMedium)
	}
	return ClassRequirement(t, r)
}

// guardBefore reports whether the guard of plan 50 §5 applies to the change set (the gate, an operation that can
// make a class not satisfiable, no break-glass), and the problems of the table before the change.
func guardBefore(ctx context.Context, a *apply, networkID string, ops []*raftv1.Operation, t *raftv1.ApprovalRequirements, breakGlass bool) (bool, []string, error) {
	if breakGlass {
		return false, nil, nil
	}
	any := false
	for _, op := range ops {
		any = any || guardOperation(op)
	}
	if !any {
		return false, nil, nil
	}
	if on, err := gateOpen(ctx, a, featureApprovals); err != nil || !on {
		return false, nil, err
	}
	p, err := tableProblems(ctx, a.tx, networkID)
	return true, p, err
}

// tableProblems are the problems of the active table and of a lowering that waits (S-169): the lowering becomes the
// active table at the end of its waiting time.
func tableProblems(ctx context.Context, q querier, networkID string) ([]string, error) {
	t, err := ApprovalTable(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	out, err := approvalProblems(ctx, q, networkID, t)
	if err != nil {
		return nil, err
	}
	next, _, _, err := PendingLowering(ctx, q, networkID)
	if err != nil || next == nil {
		return out, err
	}
	more, err := approvalProblems(ctx, q, networkID, next)
	if err != nil {
		return nil, err
	}
	for _, p := range more {
		c, rest, _ := strings.Cut(p, " needs ")
		out = append(out, c+" of the waiting lowering needs "+rest)
	}
	return out, nil
}

// anyPasskey reports whether the active table or a lowering that waits needs a passkey.
func anyPasskey(ctx context.Context, q querier, networkID string) (bool, error) {
	t, err := ApprovalTable(ctx, q, networkID)
	if err != nil {
		return false, err
	}
	next, _, _, err := PendingLowering(ctx, q, networkID)
	if err != nil {
		return false, err
	}
	return hasPasskey(t) || (next != nil && hasPasskey(next)), nil
}

// guardAfter refuses a change set after which a class of the active table is not satisfiable, when it was before
// (or the change set sets the table): the review says why. Break-glass stays the way out.
func guardAfter(ctx context.Context, a *apply, networkID string, ops []*raftv1.Operation, before []string) error {
	after, err := tableProblems(ctx, a.tx, networkID)
	if err != nil {
		return err
	}
	if p := newProblem(before, after); p != "" || (setsTable(ops) && len(after) > 0) {
		if p == "" {
			p = after[0]
		}
		return reject("the approval requirements can not be met after this change: %s", p)
	}
	return nil
}

// newProblem returns the first problem of after whose class and kind is not in before ("" none).
func newProblem(before, after []string) string {
	class := func(p string) string {
		c, rest, _ := strings.Cut(p, " needs ")
		kind, _, _ := strings.Cut(rest, " ")
		return c + " " + kind
	}
	var had []string
	for _, p := range before {
		had = append(had, class(p))
	}
	for _, p := range after {
		if !slices.Contains(had, class(p)) {
			return p
		}
	}
	return ""
}

// setsTable reports whether ops set the table (operation 88 or a step-up setting).
func setsTable(ops []*raftv1.Operation) bool {
	for _, op := range ops {
		switch op.GetOp().(type) {
		case *raftv1.Operation_SetApprovalRequirements, *raftv1.Operation_SetStepUpCritical,
			*raftv1.Operation_SetStepUpEachChange:
			return true
		}
	}
	return false
}

// neededApprovers is the number of approvals of other persons that q needs, and whether they must be owners: a value
// above the floor of the class always; the floor value (1 at high and critical) only when the network has two or more
// active owners and admins (as plans/19). With the role owner, the floor value needs an owner when the network has two
// or more owners, else an owner or admin (as the owner rule, plan 44 §3.2).
func neededApprovers(q *raftv1.ApprovalRequirement, r Risk, fe fourEyes) (int, bool) {
	n := int(q.GetApprovers())
	owner := q.GetApproverRole() == ApproverOwner
	if n > int(floorRequirement(r).GetApprovers()) {
		return n, owner
	}
	if n == 0 || !fe.required {
		return 0, false
	}
	return n, owner && fe.networkOwners >= 2
}

// approvalProblems are the classes of t that the network can not satisfy (plan 50 §5): more approvers (above the
// floor) than the persons of the role minus the author, or a passkey that too few owners and admins have.
func approvalProblems(ctx context.Context, q querier, networkID string, t *raftv1.ApprovalRequirements) ([]string, error) {
	count := func(roles string, passkey bool) (int, error) {
		var n int
		cond := ""
		if passkey {
			cond = ` AND EXISTS (SELECT 1 FROM passkey_keys c WHERE c.user_id = u.id)`
		}
		err := q.QueryRowContext(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN user_roles r ON r.user_id = u.id
			WHERE u.network_id = ? AND u.state = 'active' AND r.role IN (`+roles+`)`+cond, networkID).Scan(&n)
		return n, err
	}
	admins, err := count(`'owner', 'admin'`, false)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range riskClasses {
		c := ClassRequirement(t, r)
		need := int(c.GetApprovers())
		// The floor is conditional: it needs persons only when they are there. When they are (two or more owners
		// and admins), its approver needs a passkey too (S-173).
		passkeyNeed := need
		if need <= int(floorRequirement(r).GetApprovers()) {
			need = 0
			if admins < 2 {
				passkeyNeed = 0
			}
		}
		roles, who := `'owner', 'admin'`, "owners and admins"
		if c.GetApproverRole() == ApproverOwner {
			roles, who = `'owner'`, "owners"
		}
		if need > 0 {
			n, err := count(roles, false)
			if err != nil {
				return nil, err
			}
			if n < need+1 {
				out = append(out, fmt.Sprintf("%v needs the author and %d more %s: the network has %d", r, need, who, n))
			}
		}
		if c.GetStepUp() == StepUpPasskey || c.GetApproverStepUp() == StepUpPasskey {
			want := passkeyNeed + 1
			if c.GetApproverStepUp() != StepUpPasskey {
				want = 1
			}
			n, err := count(`'owner', 'admin'`, true)
			if err != nil {
				return nil, err
			}
			if n < want {
				out = append(out, fmt.Sprintf("%v needs passkeys of %d owners or admins: %d have one", r, want, n))
			}
		}
	}
	return out, nil
}

// guardOperation reports whether op can make a class not satisfiable (plan 50 §5): the table, the step-up settings,
// and the roles and the state of the users.
func guardOperation(op *raftv1.Operation) bool {
	switch op.GetOp().(type) {
	case *raftv1.Operation_SetApprovalRequirements, *raftv1.Operation_SetStepUpCritical,
		*raftv1.Operation_SetStepUpEachChange, *raftv1.Operation_SetUserRoles, *raftv1.Operation_SetUserState,
		*raftv1.Operation_RemoveUser:
		return true
	}
	return false
}

// putActiveTable writes the active table and the step-up settings that follow from it (the frontends and the rules
// of the passkeys read them).
func putActiveTable(ctx context.Context, a *apply, networkID string, t *raftv1.ApprovalRequirements) error {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(normalTable(t))
	if err != nil {
		return err
	}
	policy := StepUpAny
	switch {
	case ClassRequirement(t, RiskHigh).GetStepUp() == StepUpPasskey:
		policy = StepUpWebAuthnHigh
	case ClassRequirement(t, RiskCritical).GetStepUp() == StepUpPasskey:
		policy = StepUpWebAuthn
	}
	each := stepUpOrder[ClassRequirement(t, RiskLow).GetStepUp()] >= stepUpOrder[StepUpEachChange]
	_, err = a.tx.ExecContext(ctx, `UPDATE networks SET approval_requirements = ?, step_up_critical = ?,
		step_up_each_change = ? WHERE id = ?`, raw, policy, each, networkID)
	return err
}

// setApprovalRequirements is operation 88 (critical; an owner): a stronger or equal table applies at once and ends a
// lowering that waits; a lowering waits for the waiting time of the active table, with a notice. Break-glass (the
// offline root, question 400) applies a lowering at once.
func (c *changeSet) setApprovalRequirements(ctx context.Context, o *raftv1.SetApprovalRequirements) error {
	if !c.roles["owner"] {
		return reject("SetApprovalRequirements needs the role owner")
	}
	return c.putTable(ctx, normalTable(o.GetRequirements()), "SetApprovalRequirements")
}

func (c *changeSet) putTable(ctx context.Context, next *raftv1.ApprovalRequirements, op string) error {
	if err := checkTable(next); err != nil {
		return reject("%s: %v", op, err)
	}
	cur, err := ApprovalTable(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	if hasPasskey(next) {
		ms, err := authMethods(ctx, c.tx, c.net.id)
		if err != nil {
			return err
		}
		if !ms["webauthn"] {
			return reject("%s: passkeys are off in this network (auth.methods without webauthn)", op)
		}
	}
	if _, err := c.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?`,
		c.net.id, pendingApprovals); err != nil {
		return err
	}
	if !lowering(cur, next) || c.breakGlass {
		return putActiveTable(ctx, c.apply, c.net.id, next)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(next)
	if err != nil {
		return err
	}
	until := c.now + cur.GetWaitingMs()
	if _, err := c.tx.ExecContext(ctx, `INSERT INTO pending_activations (network_id, object_type, object_id, value,
		previous, until_ms, change_set_id, created_ms) VALUES (?, ?, ?, ?, NULL, ?, ?, ?)`, c.net.id, pendingApprovals,
		pendingApprovals, raw, until, c.id, c.now); err != nil {
		return err
	}
	return webhookEvent(ctx, c.apply, c.net.id, EventApprovalsLoweringPending, c.now, "",
		WebhookObject{Type: "until", ID: time.UnixMilli(until).UTC().Format(time.RFC3339), Verified: true},
		WebhookObject{Type: "user", ID: c.author, Verified: true})
}

// cancelApprovalLowering is operation 89 (medium; the floor of medium): each active owner or admin alone.
func (c *changeSet) cancelApprovalLowering(ctx context.Context, _ *raftv1.CancelApprovalLowering) error {
	if !c.roles["owner"] && !c.roles["admin"] {
		return reject("CancelApprovalLowering needs the role owner or admin")
	}
	res, err := c.tx.ExecContext(ctx, `DELETE FROM pending_activations WHERE network_id = ? AND object_type = ?`,
		c.net.id, pendingApprovals)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return reject("CancelApprovalLowering: no lowering of the approval requirements waits")
	}
	return webhookEvent(ctx, c.apply, c.net.id, EventApprovalsLoweringCancelled, c.now, "",
		WebhookObject{Type: "user", ID: c.author, Verified: true})
}

// legacyStepUp is SetStepUpCritical and SetStepUpEachChange under the gate (question 401): they set the step-up parts
// of all classes with their meaning (the floor; each-change when auth.step_up.each_change is on; a passkey for the
// classes of the policy), through the ratchet (a lowering waits). The approvers stay.
func (c *changeSet) legacyStepUp(ctx context.Context, policy *string, each *bool) error {
	cur, err := ApprovalTable(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	next := proto.Clone(cur).(*raftv1.ApprovalRequirements)
	eachOn := ClassRequirement(cur, RiskLow).GetStepUp() == StepUpEachChange ||
		ClassRequirement(cur, RiskLow).GetStepUp() == StepUpPasskey
	if each != nil {
		eachOn = *each
	}
	for _, r := range riskClasses {
		q := ClassRequirement(next, r)
		passkey := q.GetStepUp() == StepUpPasskey
		if policy != nil {
			passkey = passkeyPolicy(*policy, r)
		}
		f := floorRequirement(r)
		q.StepUp, q.ApproverStepUp = f.GetStepUp(), f.GetApproverStepUp()
		if eachOn {
			q.StepUp, q.ApproverStepUp = StepUpEachChange, StepUpEachChange
		}
		if passkey {
			q.StepUp, q.ApproverStepUp = StepUpPasskey, StepUpPasskey
		}
	}
	return c.putTable(ctx, next, "the step-up setting")
}

// activateApprovals applies the lowering that waits (BACKUP_STEP at the time of the voters).
func activateApprovals(ctx context.Context, a *apply, networkID string, t *raftv1.ApprovalRequirements, now int64) error {
	if err := putActiveTable(ctx, a, networkID, t); err != nil {
		return err
	}
	return webhookEvent(ctx, a, networkID, EventApprovalsLoweringActive, now, "")
}

// ApprovalProblems are the classes of the active table that the network can not satisfy now (plan 50 §5).
func ApprovalProblems(ctx context.Context, q querier, networkID string) ([]string, error) {
	t, err := ApprovalTable(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	return approvalProblems(ctx, q, networkID, t)
}

// FeatureApprovals is the gate of the approval requirements (the frontends show whether the table can change).
const FeatureApprovals = featureApprovals
