package fsm

// The proposers (release 0.40, plan 43 §6): a service identity of a network (a CI job) that proposes network documents
// of its object types. It is not a user: no role, no session, no device. Its change sets need the approval of an
// active owner or admin with a step-up for the change set, and four-eyes counts humans only (§6.4). The state has its
// Ed25519 public key; the token with the seed stays with the CI.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
)

const (
	// MaxProposerLife and DefaultProposerLife are the expiry of a proposer (plan 43 §6.1; the base of plan 79 §4.1).
	MaxProposerLife     = machine.MaxLife
	DefaultProposerLife = 90 * 24 * time.Hour
	// maxOpenProposals is the number of open proposals of a proposer on the current base revision (§6.5).
	maxOpenProposals = 3
)

// proposerRow is a proposer that is not revoked and not expired.
type proposerRow struct {
	id, name string
	key      sign.PublicKey
	types    []string
}

// ProposerKeyID is the key ID of a proposer key (the column proposers.key_id; the lookup of a signed request).
func ProposerKeyID(pub []byte) string { return machine.KeyID(pub) }

// machineCheck is the first refusal of the checks of the base of the machine identities (plan 79 §4.1), as a
// rejection of the operation op; an error of the state stays an error.
func machineCheck(op string, errs ...error) error {
	for _, err := range errs {
		var inv *machine.Invalid
		switch {
		case err == nil:
		case errors.As(err, &inv):
			return reject("%s: %s", op, inv.Reason)
		default:
			return err
		}
	}
	return nil
}

// loadProposer returns the proposer id of the network at now, or a rejection when it is unknown, revoked or expired.
func loadProposer(ctx context.Context, q querier, networkID, id string, now int64) (*proposerRow, error) {
	var pub []byte
	var types string
	var expires int64
	var revoked sql.NullInt64
	p := &proposerRow{id: id}
	err := q.QueryRowContext(ctx, `SELECT name, public_key, types, expires_ms, revoked_ms FROM proposers WHERE id = ?
		AND network_id = ?`, id, networkID).Scan(&p.name, &pub, &types, &expires, &revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, reject("no proposer %q", id)
	case err != nil:
		return nil, err
	case revoked.Valid:
		return nil, reject("proposer %s is revoked", p.name)
	case expires <= now:
		return nil, reject("proposer %s expired", p.name)
	}
	p.key = sign.DeviceKey(pub)
	if types != "" {
		p.types = strings.Split(types, ",")
	}
	return p, nil
}

// createProposer is operation 90 (critical): an owner or admin makes a proposer.
func (c *changeSet) createProposer(ctx context.Context, o *raftv1.CreateProposer) error {
	if err := c.require(rolesAdmin, "CreateProposer"); err != nil {
		return err
	}
	if c.proposer {
		return reject("CreateProposer: a proposer can not make a proposer")
	}
	if !ids.Valid(ids.Proposer, o.GetId()) {
		return reject("CreateProposer: proposer ID %q", o.GetId())
	}
	if err := machineCheck("CreateProposer", machine.CheckName(o.GetName()), machine.CheckKey(o.GetPublicKey())); err != nil {
		return err
	}
	types := o.GetTypes()
	if len(types) == 0 || !slices.IsSorted(types) || len(slices.Compact(slices.Clone(types))) != len(types) {
		return reject("CreateProposer: the object types must be sorted, without a duplicate, and not empty")
	}
	for _, t := range types {
		if !slices.Contains(netdoc.Types, t) {
			return reject("CreateProposer: object type %q (%s)", t, strings.Join(netdoc.Types, ", "))
		}
		if err := docTypeGate(ctx, c.apply, t); err != nil {
			return prefixed("CreateProposer", err)
		}
	}
	// G-17 (plan 79 §4.1): the key is not the key of a device or of another machine identity of each kind.
	if err := machineCheck("CreateProposer", machine.CheckExpiry(o.GetExpiresMs(), c.now),
		machine.CheckUnused(ctx, c.tx, o.GetPublicKey(), o.GetId())); err != nil {
		return err
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM proposers WHERE network_id = ? AND name = ?`, c.net.id,
		o.GetName()).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return reject("CreateProposer: the name %s is in use (also by a revoked proposer)", o.GetName())
	}
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM proposers WHERE network_id = ? AND revoked_ms IS NULL`,
		c.net.id).Scan(&n); err != nil {
		return err
	}
	if n >= machine.MaxProposers {
		return reject("CreateProposer: at most %d proposers (revoke one first)", machine.MaxProposers)
	}
	return c.exec(ctx, `INSERT INTO proposers (id, network_id, name, public_key, key_id, types, created_by, created_ms,
		expires_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, o.GetId(), c.net.id, o.GetName(), o.GetPublicKey(),
		machine.KeyID(o.GetPublicKey()), strings.Join(types, ","), c.author, c.now, o.GetExpiresMs())
}

// revokeProposer is operation 91 (low): the proposer is refused from then on; its open proposals end.
func (c *changeSet) revokeProposer(ctx context.Context, o *raftv1.RevokeProposer) error {
	if err := c.require(rolesAdmin, "RevokeProposer"); err != nil {
		return err
	}
	var revoked sql.NullInt64
	err := c.tx.QueryRowContext(ctx, `SELECT revoked_ms FROM proposers WHERE id = ? AND network_id = ?`, o.GetProposerId(),
		c.net.id).Scan(&revoked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("RevokeProposer: no proposer %q", o.GetProposerId())
	case err != nil:
		return err
	case revoked.Valid:
		return reject("RevokeProposer: proposer %s is revoked already", o.GetProposerId())
	}
	if err := c.exec(ctx, `UPDATE proposers SET revoked_ms = ? WHERE id = ?`, c.now, o.GetProposerId()); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE change_sets SET state = 'rejected' WHERE proposer_id = ? AND state = 'proposed'`,
		o.GetProposerId())
}

// verifyProposerChangeSet checks a change set of a proposer: the envelope signer is the proposer, the proposer is
// active, and its key signed the change set.
func verifyProposerChangeSet(ctx context.Context, a *apply, net *network, cs *raftv1.ChangeSet, signedCS *signv1.Signed,
	now int64, signer string) (*proposerRow, error) {
	if cs.GetAuthorUserId() != "" {
		return nil, reject("a change set has a user and a proposer as its author")
	}
	if signer != cs.GetProposerId() {
		return nil, reject("envelope signer %q is not the proposer", signer)
	}
	p, err := loadProposer(ctx, a.tx, net.id, cs.GetProposerId(), now)
	if err != nil {
		return nil, err
	}
	if err := sign.VerifyAll(sign.PurposeChangeSet, signedCS, p.key); err != nil {
		return nil, reject("the signature of proposer %s: %v", p.name, err)
	}
	return p, nil
}

// checkProposerProposal checks the rules of plan 43 §6.2 and §6.5 for a proposal of a proposer: a document of its
// object types, an origin, no approval, and at most 3 open proposals on the current base revision.
func checkProposerProposal(ctx context.Context, a *apply, in *csInput, p *raftv1.ProposeChangeSet) error {
	if in.doc == nil {
		return reject("a change set of a proposer has a network document")
	}
	// S-219 (SR-2026-12-09b), plan 43 §3.4: only a human with a session gives a secret to the network; a proposer
	// keeps the sealed value (keep_sealed).
	for _, op := range in.cs.GetOperations() {
		for _, cl := range op.GetPutIdp().GetClients() {
			if len(cl.GetSealedSecret()) > 0 {
				return reject("a proposer does not set a secret: the client %s of the IdP keeps its sealed value "+
					"(magrathea config propose by a user with -secret)", cl.GetClientId())
			}
		}
	}
	for _, t := range in.cs.GetDocumentTypes() {
		if !slices.Contains(in.proposerTypes, t) {
			return reject("proposer: the object type %s is not a type of the proposer (%s)", t,
				strings.Join(in.proposerTypes, ", "))
		}
	}
	if in.cs.GetOrigin() == "" {
		return reject("a change set of a proposer has an origin")
	}
	if len(p.GetApprovals()) > 0 {
		return reject("a proposer does not approve")
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM change_sets WHERE proposer_id = ? AND state = 'proposed'
		AND base_revision = ?`, in.author, in.current).Scan(&n); err != nil {
		return err
	}
	if n >= maxOpenProposals {
		return reject("proposer: %d open proposals on this revision: propose with replace (-replace)", n)
	}
	return nil
}

// withdrawByProposer is the rejection of a proposer of its own open change set (plan 43 §4.2 Withdraw): signed by the
// key of the proposer (purpose approval), without a user.
func withdrawByProposer(ctx context.Context, a *apply, net *network, body *raftv1.Approval, signed *signv1.Signed,
	id, state string, signedCS *signv1.Signed, now int64) error {
	if a.env.GetSigner() != body.GetProposerId() || body.GetUserId() != "" {
		return reject("envelope signer %q is not the proposer", a.env.GetSigner())
	}
	if body.GetDecision() != raftv1.Approval_DECISION_REJECT {
		return reject("a proposer does not approve")
	}
	if cs(signedCS).GetProposerId() != body.GetProposerId() {
		return reject("a proposer withdraws only its own change set")
	}
	if state != "proposed" {
		return reject("change set %s is %s, not proposed", id, state)
	}
	p, err := loadProposer(ctx, a.tx, net.id, body.GetProposerId(), now)
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeApproval, signed, p.key); err != nil {
		return reject("the signature of proposer %s: %v", p.name, err)
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE change_sets SET state = 'rejected' WHERE id = ?`, id)
	return err
}

// authorRoles are the roles of the author of in: a proposer has the roles of an admin inside its object types (plan 43
// §6.2; the state machine checks the types of each operation), never owner.
func authorRoles(ctx context.Context, a *apply, in *csInput) (map[string]bool, error) {
	if in.proposer {
		return map[string]bool{"admin": true}, nil
	}
	return userRoles(ctx, a, in.author)
}
