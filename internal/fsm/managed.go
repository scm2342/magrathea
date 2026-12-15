package fsm

// The managed scopes (release 0.40, plan 43 §7): in a managed object type, only a change set with a document of the
// type changes it (with -only: a document of one of the listed proposers). Each other change set with an operation of
// the type waits, and only break-glass (ADR-0035) applies it: the guard of the review (as plan 50 §5). Events
// (a revocation, an enrollment) are not change sets: they stay possible and show as drift.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// ManagedScopes returns the managed scopes of the network, sorted by the type.
func ManagedScopes(ctx context.Context, q querier, networkID string) ([]*raftv1.ManagedScope, error) {
	rows, err := q.QueryContext(ctx, `SELECT type, proposer_ids FROM managed_scopes WHERE network_id = ? ORDER BY type`,
		networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*raftv1.ManagedScope
	for rows.Next() {
		s := &raftv1.ManagedScope{}
		var ids string
		if err := rows.Scan(&s.Type, &ids); err != nil {
			return nil, err
		}
		if ids != "" {
			s.ProposerIds = strings.Split(ids, ",")
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// setManagedScopes is operation 92 (critical; also to remove a scope: a less strict rule is critical): it replaces the
// managed scopes. A proposer can not change them (§2.4: a document never changes the rules of its own approval).
func (c *changeSet) setManagedScopes(ctx context.Context, o *raftv1.SetManagedScopes) error {
	if err := c.require(rolesAdmin, "SetManagedScopes"); err != nil {
		return err
	}
	if c.proposer {
		return reject("SetManagedScopes: a proposer can not change the managed scopes")
	}
	// S-235 (SR-2026-12-09b): only a proposer that a scope adds must be active. A revoked or expired proposer that is
	// already in a scope does not lock the scopes: the owner can remove it, or the scope.
	cur, err := ManagedScopes(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	had := func(t, id string) bool {
		return slices.ContainsFunc(cur, func(s *raftv1.ManagedScope) bool {
			return s.GetType() == t && slices.Contains(s.GetProposerIds(), id)
		})
	}
	last := ""
	for _, s := range o.GetScopes() {
		if !slices.Contains(netdoc.Types, s.GetType()) {
			return reject("SetManagedScopes: object type %q (%s)", s.GetType(), strings.Join(netdoc.Types, ", "))
		}
		if err := docTypeGate(ctx, c.apply, s.GetType()); err != nil {
			return prefixed("SetManagedScopes", err)
		}
		if s.GetType() <= last {
			return reject("SetManagedScopes: the scopes must be sorted by the type, each type once")
		}
		last = s.GetType()
		for _, id := range s.GetProposerIds() {
			if had(s.GetType(), id) {
				continue
			}
			if _, err := loadProposer(ctx, c.tx, c.net.id, id, c.now); err != nil {
				return err
			}
		}
	}
	if err := c.exec(ctx, `DELETE FROM managed_scopes WHERE network_id = ?`, c.net.id); err != nil {
		return err
	}
	for _, s := range o.GetScopes() {
		if err := c.exec(ctx, `INSERT INTO managed_scopes (network_id, type, proposer_ids) VALUES (?, ?, ?)`, c.net.id,
			s.GetType(), strings.Join(s.GetProposerIds(), ",")); err != nil {
			return err
		}
	}
	return nil
}

// managedViolation is the reason why the change set in does not change a managed type as §7.1 requires ("": it
// does): an operation of a managed type outside a change set with a document of the type, or (with -only) of another
// author. The scopes before the change count (a change set that also changes the scopes needs them).
func managedViolation(ctx context.Context, q querier, in *csInput) (string, error) {
	scopes, err := ManagedScopes(ctx, q, in.net.id)
	if err != nil || len(scopes) == 0 {
		return "", err
	}
	for _, op := range in.cs.GetOperations() {
		for _, t := range managedTypes(op) {
			i := slices.IndexFunc(scopes, func(s *raftv1.ManagedScope) bool { return s.GetType() == t })
			if i < 0 {
				continue
			}
			s := scopes[i]
			switch {
			case in.doc == nil || !slices.Contains(in.cs.GetDocumentTypes(), t):
				return fmt.Sprintf("the object type %s is managed by a file: change the file (magrathea config propose), "+
					"or use break-glass", t), nil
			case len(s.GetProposerIds()) > 0 && !(in.proposer && slices.Contains(s.GetProposerIds(), in.author)):
				return fmt.Sprintf("the object type %s is managed by the proposers %s: only their documents change it, or "+
					"break-glass", t, strings.Join(s.GetProposerIds(), ", ")), nil
			}
		}
	}
	return "", nil
}

// managedTypes are the object types that the operation changes for the managed scopes: its type, and for DeleteGroup
// also the types that refer to the group (S-223, SR-2026-12-09b: the deletion removes its memberships, its exit
// bindings and its settings).
func managedTypes(op *raftv1.Operation) []string {
	t := docType(op)
	if t == "" {
		return nil
	}
	if op.GetDeleteGroup() != nil {
		return []string{t, netdoc.TypeMemberships, netdoc.TypeExits, netdoc.TypeSettings}
	}
	return []string{t}
}
