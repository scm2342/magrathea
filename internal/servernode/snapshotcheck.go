package servernode

// The check of the checkpoint of a snapshot from another node (ADR-0042, finding F16 of the security review).

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/attest"
	"github.com/scm2342/magrathea/internal/cluster"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// manifestChain reads and checks the manifest chain of a state database from the network fingerprint.
func manifestChain(ctx context.Context, db *sql.DB, fingerprint []byte) (*manifest.Chain, [][]byte, error) {
	rows, err := db.QueryContext(ctx, `SELECT signed FROM manifests ORDER BY version`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var raw [][]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, nil, err
		}
		raw = append(raw, b)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 {
		return nil, nil, nil
	}
	var chain *manifest.Chain
	for i, b := range raw {
		s := &signv1.Signed{}
		if err := proto.Unmarshal(b, s); err != nil {
			return nil, nil, fmt.Errorf("manifest version %d: %w", i+1, err)
		}
		if i == 0 {
			if chain, err = manifest.New(s, fingerprint); err != nil {
				return nil, nil, err
			}
		} else if err := chain.Append(s); err != nil {
			return nil, nil, err
		}
	}
	return chain, raw, nil
}

// manifestPeers are the nodes of one manifest: the peers of the connections for the attestations (a new node does
// not know the nodes of the checkpoint yet).
type manifestPeers struct {
	nodes   []*signv1.ManifestNode
	apiPort uint16
	db      *sql.DB
}

func (p manifestPeers) node(id string) *signv1.ManifestNode {
	for _, n := range p.nodes {
		if n.GetId() == id {
			return n
		}
	}
	return nil
}

func (p manifestPeers) NodeOfPin(pin []byte) (string, bool) {
	for _, n := range p.nodes {
		if bytes.Equal(n.GetTlsSpkiHash(), pin) {
			return n.GetId(), true
		}
	}
	return "", false
}

func (p manifestPeers) Pin(id string) ([]byte, bool) {
	if n := p.node(id); n != nil {
		return n.GetTlsSpkiHash(), true
	}
	return nil, false
}

func (p manifestPeers) Addresses(id string) []string {
	return nodeAddresses(p.node(id), p.apiPort, p.db)
}

func (p manifestPeers) IsVoter(id string) bool {
	n := p.node(id)
	return n != nil && n.GetRole() == signv1.ManifestNode_ROLE_VOTER
}

// checkSnapshot returns the check of raftnode.Config.CheckSnapshot: the manifest chain of the checkpoint is valid
// from the fingerprint and extends the chain of this node, and more than half of the voters of its manifest attest
// its state hash (this node counts too, when it has the checkpoint).
func checkSnapshot(fingerprint []byte, self string, local *sql.DB, own *attest.Store, cert tls.Certificate,
	apiPort uint16) func(ctx context.Context, cp *sql.DB, index uint64, h [32]byte) error {
	return func(ctx context.Context, cp *sql.DB, index uint64, h [32]byte) error {
		chain, raw, err := manifestChain(ctx, cp, fingerprint)
		if err != nil {
			return fmt.Errorf("the manifest chain of the checkpoint: %w", err)
		}
		if chain == nil {
			return errors.New("the checkpoint has no manifest")
		}
		_, mine, err := manifestChain(ctx, local, fingerprint)
		if err != nil {
			return fmt.Errorf("the manifest chain of this node: %w", err)
		}
		if len(mine) > len(raw) {
			return fmt.Errorf("the checkpoint has manifest version %d, this node %d", len(raw), len(mine))
		}
		for i := range mine {
			if !bytes.Equal(mine[i], raw[i]) {
				return fmt.Errorf("manifest version %d differs from the one of this node", i+1)
			}
		}
		m := chain.Current()
		d := &cluster.Dialer{Cert: cert, Peers: manifestPeers{nodes: m.GetNodes(), apiPort: apiPort, db: cp}}
		voters, agree := 0, 0
		var errs []error
		for _, n := range m.GetNodes() {
			if n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
				continue
			}
			voters++
			var b []byte
			if n.GetId() == self {
				b = own.Get(index)
			} else {
				actx, cancel := context.WithTimeout(ctx, 15*time.Second)
				b, err = d.Attestation(actx, n.GetId(), index)
				cancel()
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", n.GetName(), err))
					continue
				}
			}
			if b == nil {
				errs = append(errs, fmt.Errorf("%s: no attestation of checkpoint %d", n.GetName(), index))
				continue
			}
			s := &signv1.Signed{}
			if err := proto.Unmarshal(b, s); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", n.GetName(), err))
				continue
			}
			got, err := attest.Verify(s, fingerprint, n.GetId(), index, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
				Key: n.GetApiPubkey()})
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", n.GetName(), err))
				continue
			}
			if got != h {
				errs = append(errs, fmt.Errorf("%s attests another state hash", n.GetName()))
				continue
			}
			agree++
		}
		if 2*agree <= voters {
			return fmt.Errorf("%d of %d voters attest the state hash of checkpoint %d: %w", agree, voters, index,
				errors.Join(errs...))
		}
		return nil
	}
}
