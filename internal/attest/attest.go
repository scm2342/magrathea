// Package attest is the attestation of the state at the checkpoints (ADR-0042, finding F16 of the security
// review): each node signs (network, index, state hash) with its node key; a node restores a snapshot of another
// node only when more than half of the voters attest the state hash of its checkpoint.
package attest

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// keep is the number of attestations that a node keeps (the checkpoints of its copies, and some more).
const keep = 4

// Sign makes the attestation of the node for a checkpoint.
func Sign(s sign.Signer, fingerprint []byte, nodeID string, index uint64, stateHash [32]byte) (*signv1.Signed, error) {
	return sign.SignMessage(sign.PurposeAttestation, &signv1.StateAttestation{Version: 1, NetworkFingerprint: fingerprint,
		NodeId: nodeID, Index: index, StateHash: stateHash[:]}, s)
}

// Verify checks a signed attestation of the node for the checkpoint and returns its state hash.
func Verify(signed *signv1.Signed, fingerprint []byte, nodeID string, index uint64, key sign.PublicKey) ([32]byte, error) {
	var h [32]byte
	if err := sign.VerifyAll(sign.PurposeAttestation, signed, key); err != nil {
		return h, err
	}
	a := &signv1.StateAttestation{}
	if err := proto.Unmarshal(signed.GetBody(), a); err != nil {
		return h, err
	}
	switch {
	case a.GetVersion() != 1:
		return h, fmt.Errorf("attest: version %d", a.GetVersion())
	case !bytes.Equal(a.GetNetworkFingerprint(), fingerprint):
		return h, errors.New("attest: another network")
	case a.GetNodeId() != nodeID || a.GetIndex() != index:
		return h, errors.New("attest: another node or checkpoint")
	case len(a.GetStateHash()) != 32:
		return h, errors.New("attest: state hash")
	}
	copy(h[:], a.GetStateHash())
	return h, nil
}

// Store keeps the attestations of this node for its last checkpoints.
type Store struct {
	signer      sign.Signer
	fingerprint []byte
	nodeID      string

	mu    sync.Mutex
	items map[uint64][]byte // index: the signed attestation (protobuf)
}

// NewStore returns the store of the node.
func NewStore(s sign.Signer, fingerprint []byte, nodeID string) *Store {
	return &Store{signer: s, fingerprint: fingerprint, nodeID: nodeID, items: map[uint64][]byte{}}
}

// Record signs and keeps the attestation of a checkpoint (raftnode.Config.OnCheckpoint).
func (s *Store) Record(index uint64, stateHash [32]byte) error {
	signed, err := Sign(s.signer, s.fingerprint, s.nodeID, index, stateHash)
	if err != nil {
		return err
	}
	b, err := proto.Marshal(signed)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[index] = b
	for len(s.items) > keep {
		oldest := index
		for i := range s.items {
			oldest = min(oldest, i)
		}
		delete(s.items, oldest)
	}
	return nil
}

// Get returns the signed attestation of a checkpoint, or nil.
func (s *Store) Get(index uint64) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items[index]
}
