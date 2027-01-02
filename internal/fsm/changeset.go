package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// Limits of a change set.
const (
	maxClockSkewMs = 5 * 60 * 1000 // ±5 minutes, as for signed requests (plans/16)
	maxOperations  = 1000
	maxApprovals   = 16
)

// changeSet is the context of the operations of one change set.
type changeSet struct {
	*apply
	net      *network
	id       string
	author   string
	roles    map[string]bool // roles of the author at this index
	now      int64
	revision uint64 // the revision that this change set makes

	policyChanged bool // SetPolicy was applied: check the policy after all operations
	document      bool // a change set of a network document (plan 43): SetGroupMembers keeps the devices
	memberLosses  int  // a change set of a document: the users that leave a group (the deletion rule, plan 43 §5.1)
	manifestOps   int  // operations that change the cluster manifest (at most one, plans/23)
	signing       bool // the manifest waits for the signatures of the voters (settle: state "approved")
	// The limits of release 0.28 (plan 35): the risk of a longer value than the layer above, and its warnings.
	idleRisk     Risk
	idleWarnings []string
	// limits: the limits of the devices before the operations (plan 68, after the gate check/session-limit; else nil).
	limits map[string]*statemodel.Idle
	// peerAccess: the network access of the WireGuard peers before the operations (plan 68 §4.4, §4.7).
	peerAccess map[string]statemodel.PeerAccess
	// shortDevices: the user devices that get a short limit or a shorter short limit in the change set (the review
	// of S-551 and S-560 after the compilation of the state).
	shortDevices []string
	// The risk and the warnings of an operation that depend on the state before it (release 0.36:
	// oidc.local_credentials, plan 32 §2.11).
	extraRisk     Risk
	extraWarnings []string
	// breakGlass: a root approval (ADR-0035) approves the change set; a backup target and new recipients apply at once
	// (44-C, question 333).
	breakGlass bool
	// proposer: the author is a proposer (plan 43 §6), not a user.
	proposer bool
	// k8s: the author is the operator of this Kubernetes cluster (plan 56 §6), not a user.
	k8s string
	// k8sChanged: a PutK8sCluster; the review shows who reaches the Services of the clusters (plan 56 §4).
	k8sChanged bool
	// k8sIdentity: the clusters of a PutK8sCluster with the field identity in a namespace entry (plan 66 §4).
	k8sIdentity []string
}

// applyChangeSet applies an approved change set as one revision (plans/11, plans/16). Version 1 checks:
//  1. The author and each approver signed with the signing key of an active device that the user owns.
//  2. Each approval approves exactly this change set (hash) at its base revision. The base revision is the current
//     revision: a change set on an older base must be rebased, signed and approved again.
//  3. The author approved the change set (Phase 1: self-approval). Other valid approvals are recorded.
//  4. The roles of the author permit each operation (see ops.go). The invariants hold after all operations.
//
// Version 1 does not check effects_hash: the effects come with the compiler (Phase 2 makes version 2).
func applyChangeSet(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	// After the first version-2 change set, the network refuses version 1 (plans/19). Entries before it replay
	// with the rules of version 1.
	if v, err := changeSetVersion(ctx, a, net.id); err != nil {
		return err
	} else if v > 1 {
		return reject("change set version 1 is not permitted any more (the network uses version %d)", v)
	}
	p := &raftv1.ApplyChangeSet{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ApplyChangeSet")
	}
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("time_ms not set")
	}
	if err := a.fresh(now); err != nil {
		return err
	}

	// The author is named in the body; the signature must be checked before the body is used. The body is parsed
	// once to find the author, and trusted only after the signature of one of the author's devices is valid.
	signedCS := p.GetChangeSet()
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(signedCS.GetBody(), cs); err != nil {
		return reject("malformed change set")
	}
	author := cs.GetAuthorUserId()
	if a.env.GetSigner() != author {
		return reject("envelope signer %q is not the author", a.env.GetSigner())
	}
	if err := verifyUserSignature(ctx, a, net.id, author, sign.PurposeChangeSet, signedCS); err != nil {
		return err
	}

	// Content of the change set.
	if cs.GetVersion() != 1 {
		return reject("change set body version %d unknown", cs.GetVersion())
	}
	if !ids.Valid(ids.ChangeSet, cs.GetId()) || cs.GetNetworkId() != net.id {
		return reject("change set ID %q invalid or for another network", cs.GetId())
	}
	// The device of the author can have a clock ahead of the leader, within the permitted difference (plans/16).
	if cs.GetCreatedMs() > now+maxClockSkewMs || cs.GetExpiresMs() <= now {
		return reject("change set is expired or not yet created at time_ms")
	}
	if err := withoutDocument(ctx, a, &csInput{cs: cs}); err != nil { // S-197: version 1 has no document either
		return err
	}
	if n := len(cs.GetOperations()); n == 0 || n > maxOperations {
		return reject("change set has %d operations (1 to %d)", n, maxOperations)
	}
	current, prevHash, err := currentRevision(ctx, a, net.id)
	if err != nil {
		return err
	}
	if cs.GetBaseRevision() != current {
		return reject("base revision %d is not the current revision %d: rebase, then approve again", cs.GetBaseRevision(), current)
	}

	// Approvals.
	csHash := sha256.Sum256(signedCS.GetBody())
	if len(p.GetApprovals()) > maxApprovals {
		return reject("more than %d approvals", maxApprovals)
	}
	type approval struct {
		user   string
		signed []byte
		time   int64
	}
	var approvals []approval
	seen := map[string]bool{}
	for i, s := range p.GetApprovals() {
		ap := &raftv1.Approval{}
		if err := proto.Unmarshal(s.GetBody(), ap); err != nil {
			return reject("approval %d: malformed", i)
		}
		if err := verifyUserSignature(ctx, a, net.id, ap.GetUserId(), sign.PurposeApproval, s); err != nil {
			if r := asRejection(err); r != nil {
				return reject("approval %d: %s", i, r.reason)
			}
			return err
		}
		switch {
		case ap.GetVersion() != 1:
			return reject("approval %d: body version %d unknown", i, ap.GetVersion())
		case !bytes.Equal(ap.GetChangeSetHash(), csHash[:]) || ap.GetBaseRevision() != cs.GetBaseRevision():
			return reject("approval %d: for another change set or base revision", i)
		case ap.GetDecision() != raftv1.Approval_DECISION_APPROVE:
			return reject("approval %d: decision is not approve", i)
		case seen[ap.GetUserId()]:
			return reject("approval %d: user %s approved twice", i, ap.GetUserId())
		}
		seen[ap.GetUserId()] = true
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(s)
		if err != nil {
			return err
		}
		approvals = append(approvals, approval{ap.GetUserId(), raw, ap.GetTimeMs()})
	}
	if !seen[author] {
		return reject("the author did not approve the change set")
	}

	// Operations, in order. Each operation sees the result of the operations before it.
	roles, err := userRoles(ctx, a, author)
	if err != nil {
		return err
	}
	var approvers []string
	for _, ap := range approvals {
		approvers = append(approvers, ap.user)
	}
	// Plan 79 §4.7 (G-10): an owner as the author or an approver, also in version 1.
	if gatekeeperOwnerNeeded(ctx, a.tx, net.id, cs.GetOperations(), now) {
		if err := activeOwnerAmong(ctx, a, approvers); err != nil {
			return err
		}
	}
	if exemptsOwnDevice(ctx, a.tx, author, cs.GetOperations()) { // plan 79 §4.7 (G-11)
		if err := otherApproverAmong(ctx, a, author, approvers, exemptOwnWarning); err != nil {
			return err
		}
	}
	c := &changeSet{apply: a, net: net, id: cs.GetId(), author: author, roles: roles, now: now, revision: current + 1}
	// S-406 (SR-2026-12-18): the peers after their end are ended before the operations (plan 58 §6).
	if err := c.endExpiredPeers(ctx); err != nil {
		return err
	}
	if err := c.limitsBefore(ctx); err != nil { // plan 68 §4.4
		return err
	}
	gkBefore, err := c.gatekeeperBefore(ctx)
	if err != nil {
		return err
	}
	destsBefore, err := destinationsInScopes(ctx, a, net.id) // plan 79 §4.8 (G-14)
	if err != nil {
		return err
	}
	// The undo operations (rollback, plans/11): the inverse of each operation from the state before it.
	var undo []*raftv1.Operation
	reversible := true
	for i, op := range cs.GetOperations() {
		inv, ok, err := c.inverse(ctx, op)
		if err != nil {
			return err
		}
		reversible = reversible && ok
		if ok {
			undo = append([]*raftv1.Operation{inv}, undo...)
		}
		if err := c.operation(ctx, op); err != nil {
			if r := asRejection(err); r != nil {
				return reject("operation %d: %s", i, r.reason)
			}
			return err
		}
	}
	if c.signing {
		return reject("the manifest needs the signatures of the voters: use ApplyChangeSet version 2")
	}
	if err := checkInvariants(ctx, a, net.id); err != nil {
		return err
	}
	if err := refuseDestinationsInScopes(ctx, a, net.id, destsBefore); err != nil {
		return err
	}
	if _, own, err := c.gatekeeperLeaves(ctx, gkBefore); err != nil {
		return err
	} else if own { // S-667: as the exemption of the own device
		if err := otherApproverAmong(ctx, a, author, approvers, leaveOwnWarning); err != nil {
			return err
		}
	}
	if err := c.limitsAfter(ctx, cs.GetOperations()); err != nil { // plan 68 §4.4: the floors, question 603
		return err
	}
	if c.policyChanged {
		if err := c.checkPolicy(ctx); err != nil {
			return err
		}
	}
	if _, err := refreshGenerated(ctx, a, net.id, now); err != nil { // release 0.40 (plan 47 §5.2, §5.3)
		return err
	}

	// Records: the change set, its approvals and the revision.
	signedRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signedCS)
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO change_sets VALUES (?, ?, ?, ?, 'applied', NULL, ?, ?, ?, ?, NULL, NULL)`,
		cs.GetId(), net.id, cs.GetBaseRevision(), author, signedRaw, csHash[:], cs.GetCreatedMs(), cs.GetExpiresMs()); err != nil {
		return err
	}
	for _, ap := range approvals {
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO change_set_approvals VALUES (?, ?, 'approve', ?, ?)`,
			cs.GetId(), ap.user, ap.signed, ap.time); err != nil {
			return err
		}
	}
	var undoRaw []byte
	if reversible {
		undoRaw, err = proto.MarshalOptions{Deterministic: true}.Marshal(&raftv1.OperationList{Operations: undo})
		if err != nil {
			return err
		}
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO revisions VALUES (?, ?, ?, ?, ?, ?, ?)`, net.id, c.revision, cs.GetId(),
		RevisionHash(net.id, c.revision, prevHash, a.env.GetPayload()), prevHash, now, undoRaw)
	return err
}

// verifyUserSignature checks that the signing key of an active device of the user signed s for purpose p. A user
// acts only through a device (plans/16). The user must exist in the network and must not be disabled.
func verifyUserSignature(ctx context.Context, a *apply, networkID, userID string, p sign.Purpose, s *signv1.Signed) error {
	var state string
	err := a.tx.QueryRowContext(ctx, `SELECT state FROM users WHERE id = ? AND network_id = ?`, userID, networkID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("unknown user %q", userID)
	}
	if err != nil {
		return err
	}
	if state == "disabled" {
		return reject("user %s is disabled", userID)
	}
	rows, err := a.tx.QueryContext(ctx, `SELECT signing_pubkey FROM devices WHERE owner_user_id = ? AND state = 'active'`, userID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var keys []sign.PublicKey
	for rows.Next() {
		var k []byte
		if err := rows.Scan(&k); err != nil {
			return err
		}
		keys = append(keys, sign.DeviceKey(k))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(keys) == 0 {
		return reject("user %s has no active device", userID)
	}
	if err := sign.VerifyThreshold(p, s, keys, 1); err != nil {
		// The reason first (a bug report of 2026-12-01): a session on a device of another owner signs with that device.
		return reject("no active device of user %s signed (a change needs a device of the user; a login on "+
			"another device can only read): %v", userID, err)
	}
	return nil
}

// currentRevision returns the number and the hash of the newest revision.
func currentRevision(ctx context.Context, a *apply, networkID string) (uint64, []byte, error) {
	var n uint64
	var h []byte
	err := a.tx.QueryRowContext(ctx, `SELECT number, hash FROM revisions WHERE network_id = ? ORDER BY number DESC LIMIT 1`,
		networkID).Scan(&n, &h)
	return n, h, err
}

// heldRoles returns the roles that the user holds (user_roles), also the pending and lapsed ones (plan 47 §7.1): the
// owner rule and the four-eyes count use them, so that a lapse never makes a control weaker (S-216).
func heldRoles(ctx context.Context, a *apply, userID string) (map[string]bool, error) {
	roles, err := column(ctx, a.tx, `SELECT role FROM user_roles WHERE user_id = ?`, userID)
	out := map[string]bool{}
	for _, r := range roles {
		out[r] = true
	}
	return out, err
}

func userRoles(ctx context.Context, a *apply, userID string) (map[string]bool, error) {
	// Plan 47 §7.1: the roles that act (a pending or lapsed role does not; acting_roles is user_roles before the gate).
	rows, err := a.tx.QueryContext(ctx, `SELECT role FROM acting_roles WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := map[string]bool{}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		roles[r] = true
	}
	return roles, rows.Err()
}

// checkInvariants checks the rules that must hold after each change set (plans/13): at least one local user with
// the role owner that is not disabled.
func checkInvariants(ctx context.Context, a *apply, networkID string) error {
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM users u JOIN user_roles r ON r.user_id = u.id
		WHERE u.network_id = ? AND u.kind = 'local' AND u.state <> 'disabled' AND r.role = 'owner'`, networkID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return reject("invariant: at least one local owner that is not disabled")
	}
	if err := checkK8s(ctx, a, networkID); err != nil { // release 0.47 (plan 56 §4, §11.1)
		return err
	}
	if err := checkWorkload(ctx, a, networkID); err != nil { // release 0.58 (plan 73 §12)
		return err
	}
	return checkServices(ctx, a, networkID) // release 0.51 (plan 61 §7.1)
}

// checkPolicy parses the policy and checks its references against the state after all operations (plans/17).
// Only a change of the policy is checked: a later deletion of a group or a revocation of a device must never be
// blocked by a reference in the policy (the compiler then matches nothing and warns).
func (c *changeSet) checkPolicy(ctx context.Context) error {
	var text string
	if err := c.tx.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, c.net.id).Scan(&text); err != nil {
		return err
	}
	p, err := policy.Parse(text)
	if err != nil {
		return reject("policy: %v", err)
	}
	// The parts of the policy language behind a feature gate (an older node does not parse them): none after the
	// base of release 0.15.0. A new kind needs an entry here, with its feature.
	for _, g := range []struct {
		kind, feature string
	}{} { // a slice: the same order (the reason) on each node
		if !p.Uses(g.kind) {
			continue
		}
		lack, err := featureLack(ctx, c.apply, g.feature)
		if err != nil {
			return err
		}
		if len(lack) > 0 {
			return reject("policy: %s: needs a newer Magrathea on the nodes %s", g.kind, strings.Join(lack, ", "))
		}
	}
	names := policy.Names{Groups: map[string]bool{}, Users: map[string]bool{}, Devices: map[string]bool{},
		Routes: map[string]bool{}, Exits: map[string]bool{}, Nodes: map[string]bool{}, Bridges: map[string]bool{}}
	for _, q := range []struct {
		set   map[string]bool
		query string
	}{
		{names.Groups, `SELECT name FROM groups WHERE network_id = ? AND deleted_ms IS NULL`},
		{names.Users, `SELECT login FROM users WHERE network_id = ?`},
		{names.Devices, `SELECT name FROM devices WHERE network_id = ?1 AND state <> 'revoked'
			UNION SELECT name FROM k8s_proxies WHERE network_id = ?1
			UNION SELECT name FROM service_identities WHERE network_id = ?1 AND removed_ms IS NULL`},
		{names.Routes, `SELECT name FROM routes WHERE network_id = ?`},
		{names.Exits, `SELECT name FROM exit_nodes WHERE network_id = ?`},
		{names.Nodes, `SELECT name FROM nodes WHERE network_id = ? AND state = 'active'`},
		// plan 58: a bridge needs the gate op/103, so all nodes parse wireguard:<bridge>
		{names.Bridges, `SELECT name FROM wireguard_bridges WHERE network_id = ? AND deleted_ms IS NULL`},
	} {
		rows, err := c.tx.QueryContext(ctx, q.query, c.net.id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			q.set[n] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	// group:mg:new-device (release 0.17): only behind the gate (an older node can not parse it).
	if on, err := gateOpen(ctx, c.apply, featureAutoRestricted); err != nil {
		return err
	} else if on {
		names.Groups[policy.GroupNewDevice] = true
	}
	if p.UsesServiceDevice() { // release 0.47 (plan 56 §7.1): an older node does not parse the name
		if on, err := gateOpen(ctx, c.apply, featureK8sDevice); err != nil {
			return err
		} else if !on {
			return reject("policy: the device of a Kubernetes Service needs release 0.47 on all server nodes")
		}
	}
	if err := p.Check(names); err != nil {
		return reject("policy: %v", err)
	}
	return nil
}
