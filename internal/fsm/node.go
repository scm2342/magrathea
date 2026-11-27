package fsm

import (
	"context"
	"database/sql"
	"errors"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
)

// network is the network row that most commands need.
type network struct {
	id    string
	cidr4 string
	cidr6 string
}

// loadNetwork returns the network. Phase 1 has one network for each state (question 6).
func loadNetwork(ctx context.Context, a *apply) (*network, error) {
	n := &network{}
	err := a.tx.QueryRowContext(ctx, `SELECT id, cidr4, cidr6 FROM networks`).Scan(&n.id, &n.cidr4, &n.cidr6)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, reject("no network: InitNetwork must come first")
	}
	return n, err
}

// verifyNodeSigner checks a command that a node makes itself (plans/15, ADR-0027): the signer is an active node
// of the network, and its API key signed the exact payload bytes (purpose raft-command).
func verifyNodeSigner(ctx context.Context, a *apply, networkID string) error {
	var key []byte
	err := a.tx.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`,
		a.env.GetSigner(), networkID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("signer %q is not an active node", a.env.GetSigner())
	}
	if err != nil {
		return err
	}
	signed := &signv1.Signed{Body: a.env.GetPayload(), Signatures: a.env.GetSignatures()}
	pub := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}
	if err := sign.VerifyAll(sign.PurposeRaftCommand, signed, pub); err != nil {
		return reject("signature: %v", err)
	}
	return a.sealedBy()
}
