// Package attstmt is the statement of the voters about the document versions with attachments (plan 60 §3.4): each
// hour, the voters sign "the current versions with attachments of network N at manifest version V have the hashes of
// the set S, at hour T". A voter signs only the set of its replicated state. A statement is valid with the signatures
// of more than half of the voters of version V. The agent gives an attachment (a CA certificate for the trust store
// of the user) to a frontend only when the hash of its version is in the set: one compromised node can not give
// another file. The form is the statement of the credential key (ADR-0078, package credkey).
package attstmt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

const (
	// Interval is the time between two statements.
	Interval = time.Hour
	// MaxAge is the age at which the agent refuses a statement: after a new version, the old statement stops to be
	// valid.
	MaxAge = 3 * time.Hour
	// skew is the age of an hour that a voter still signs.
	skew = 2 * time.Hour
	// voterAhead and agentAhead are the time that a statement can be ahead of the clock of a voter and of an agent.
	voterAhead = 10 * time.Minute
	agentAhead = 30 * time.Minute
)

// Errors of Verify.
var (
	ErrNoStatement = errors.New("the server nodes gave no statement of the voters for the attachments: " +
		"update all server nodes, then wait some minutes")
	ErrOtherVersion = errors.New("attstmt: the statement is for another manifest version")
	ErrNotInSet     = errors.New("the version of the document is not in the statement of the voters: wait some " +
		"minutes, or the server node gave a version that the owners did not approve")
)

// Hour returns the start of the hour of t, in ms.
func Hour(t time.Time) int64 { return t.Truncate(Interval).UnixMilli() }

// SetHash is the SHA-256 of the sorted version hashes.
func SetHash(hashes [][]byte) []byte {
	s := slices.Clone(hashes)
	slices.SortFunc(s, bytes.Compare)
	h := sha256.New()
	for _, v := range s {
		h.Write(v)
	}
	return h.Sum(nil)
}

// Body returns the body of a statement.
func Body(fingerprint []byte, version uint64, setHash []byte, timeMs int64) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(&signv1.AttachmentStatement{Version: 1,
		NetworkFingerprint: fingerprint, ManifestVersion: version, SetHash: setHash, TimeMs: timeMs})
}

// Parse returns the statement of a body.
func Parse(body []byte) (*signv1.AttachmentStatement, error) {
	st := &signv1.AttachmentStatement{}
	if err := proto.Unmarshal(body, st); err != nil {
		return nil, err
	}
	if st.GetVersion() != 1 {
		return nil, fmt.Errorf("attstmt: version %d", st.GetVersion())
	}
	if len(st.GetSetHash()) != sha256.Size {
		return nil, errors.New("attstmt: set hash size")
	}
	return st, nil
}

// Answer is the signature of a voter for a statement that another node asks for: only for the own network, the
// newest manifest of the voter, the set of its state (setHash; nil: no attachments), and a time at the start of an
// hour near its clock. nil: no signature.
func Answer(s sign.Signer, fingerprint []byte, current uint64, setHash []byte, now time.Time, body []byte) *signv1.Signed {
	st, err := Parse(body)
	if err != nil || len(setHash) != sha256.Size || !bytes.Equal(st.GetNetworkFingerprint(), fingerprint) ||
		st.GetManifestVersion() != current || !bytes.Equal(st.GetSetHash(), setHash) {
		return nil
	}
	t := time.UnixMilli(st.GetTimeMs())
	if st.GetTimeMs()%Interval.Milliseconds() != 0 || now.Sub(t) > skew || t.Sub(now) > voterAhead {
		return nil
	}
	signed, err := sign.Sign(sign.PurposeAttachments, body, s)
	if err != nil {
		return nil
	}
	return signed
}

// Verify checks a statement for the manifest m (its version, its network, more than half of its voters) at the time
// now (at most MaxAge old), and that hashes is its set. A statement for another manifest version gives
// ErrOtherVersion.
func Verify(s *signv1.Signed, hashes [][]byte, fingerprint []byte, m *signv1.Manifest, now time.Time) error {
	if s == nil || len(s.GetBody()) == 0 {
		return ErrNoStatement
	}
	st, err := Parse(s.GetBody())
	if err != nil {
		return err
	}
	if !bytes.Equal(st.GetNetworkFingerprint(), fingerprint) {
		return errors.New("attstmt: the statement is for another network")
	}
	if st.GetManifestVersion() != m.GetVersion() {
		return fmt.Errorf("%w (%d, the manifest of this device: %d)", ErrOtherVersion, st.GetManifestVersion(),
			m.GetVersion())
	}
	voters := manifest.VoterIdentities(m)
	if err := sign.VerifyThreshold(sign.PurposeAttachments, s, voters, sign.Majority(len(voters))); err != nil {
		return fmt.Errorf("attstmt: %w", err)
	}
	t := time.UnixMilli(st.GetTimeMs())
	if now.Sub(t) > MaxAge || t.Sub(now) > agentAhead {
		return fmt.Errorf("attstmt: the statement of %s is too old or in the future", t.UTC().Format(time.RFC3339))
	}
	if !bytes.Equal(SetHash(hashes), st.GetSetHash()) {
		return errors.New("attstmt: the set of the node is not the set of the statement")
	}
	return nil
}

// Version returns the manifest version of a statement (0: not a statement).
func Version(s *signv1.Signed) uint64 {
	st, err := Parse(s.GetBody())
	if err != nil {
		return 0
	}
	return st.GetManifestVersion()
}

// Contains reports whether the version hash h is in the set.
func Contains(hashes [][]byte, h []byte) bool {
	return slices.ContainsFunc(hashes, func(v []byte) bool { return bytes.Equal(v, h) })
}

// Keeper makes the statements of a node: each minute it checks whether its newest statement is for the newest
// manifest, the set of the state and the current hour; else it signs the statement, asks the other voters for their
// signatures, and keeps the newest valid statement for GetAttachmentStatement. Without attachments in the state it
// makes no statement.
type Keeper struct {
	Signer      sign.Signer
	Fingerprint []byte
	NodeID      string
	Manifest    func() *signv1.Manifest // the newest manifest of the node
	// Hashes returns the hashes of the current versions with attachments of the state (empty: none).
	Hashes func(ctx context.Context) ([][]byte, error)
	// Ask asks a node for its signature of the body (cluster.Dialer.Attachments).
	Ask func(ctx context.Context, nodeID string, body []byte) ([]byte, error)
	Now func() time.Time
	Log *slog.Logger

	mu      sync.Mutex
	newest  *signv1.Signed
	hashes  [][]byte
	at      int64
	version uint64
	set     []byte
}

const (
	check = time.Minute
	retry = 5 * time.Second
)

// Run makes the statements until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	for {
		wait := check
		if !k.Round(ctx) {
			wait = retry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// set returns the sorted hashes of the state and their set hash; nil: no attachments, or an error.
func (k *Keeper) state(ctx context.Context) ([][]byte, []byte) {
	hashes, err := k.Hashes(ctx)
	if err != nil {
		k.Log.Warn("attachment statement: the set of the state", "error", err)
		return nil, nil
	}
	if len(hashes) == 0 {
		return nil, nil
	}
	slices.SortFunc(hashes, bytes.Compare)
	return hashes, SetHash(hashes)
}

// Round makes the statement of the current hour when it is due, and reports whether the node is done (a valid
// statement, or no attachments).
func (k *Keeper) Round(ctx context.Context) bool {
	m := k.Manifest()
	if m == nil {
		return false
	}
	hashes, set := k.state(ctx)
	if set == nil {
		k.drop()
		return true
	}
	now := k.Now()
	hour := Hour(now)
	k.mu.Lock()
	fresh := k.newest != nil && k.version == m.GetVersion() && bytes.Equal(k.set, set) && k.at >= hour
	k.mu.Unlock()
	if fresh {
		return true
	}
	body, err := Body(k.Fingerprint, m.GetVersion(), set, hour)
	if err != nil {
		return false
	}
	var parts []*signv1.Signed
	if own := Answer(k.Signer, k.Fingerprint, m.GetVersion(), set, now, body); own != nil {
		parts = append(parts, own)
	} else {
		k.Log.Warn("attachment statement: this node does not sign its own statement", "manifest_version", m.GetVersion())
	}
	for _, n := range m.GetNodes() {
		if n.GetId() == k.NodeID || n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
			continue
		}
		actx, cancel := context.WithTimeout(ctx, 15*time.Second)
		raw, err := k.Ask(actx, n.GetId(), body)
		cancel()
		s := &signv1.Signed{}
		if err != nil || raw == nil || proto.Unmarshal(raw, s) != nil {
			k.Log.Info("attachment statement: no signature of a voter", "node", n.GetId(),
				"manifest_version", m.GetVersion(), "error", err)
			continue
		}
		s = sign.Filter(sign.PurposeAttachments, s, manifest.VoterIdentities(m))
		if s == nil || !bytes.Equal(s.GetBody(), body) {
			k.Log.Warn("attachment statement: the answer of a voter has no valid signature", "node", n.GetId(),
				"manifest_version", m.GetVersion())
			continue
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return false
	}
	st := freshness.Merge(parts[0], parts[1:]...)
	if err := Verify(st, hashes, k.Fingerprint, m, now); err != nil {
		k.Log.Info("attachment statement not valid yet", "manifest_version", m.GetVersion(), "error", err)
		return false
	}
	k.mu.Lock()
	k.newest, k.hashes, k.at, k.version, k.set = st, hashes, hour, m.GetVersion(), set
	k.mu.Unlock()
	k.Log.Info("attachment statement", "manifest_version", m.GetVersion(), "versions", len(hashes),
		"signatures", len(st.GetSignatures()))
	return true
}

// drop forgets the statement: the state has no attachments.
func (k *Keeper) drop() {
	k.mu.Lock()
	k.newest, k.hashes, k.set = nil, nil, nil
	k.mu.Unlock()
}

// Get returns the newest valid statement and its set (nil: none).
func (k *Keeper) Get() (*signv1.Signed, [][]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.newest, k.hashes
}

// AnswerRaw is the answer of this node to another node (cluster.Mux.ServeAttachments).
func (k *Keeper) AnswerRaw(ctx context.Context, body []byte) []byte {
	m := k.Manifest()
	if m == nil {
		return nil
	}
	_, set := k.state(ctx)
	s := Answer(k.Signer, k.Fingerprint, m.GetVersion(), set, k.Now(), body)
	if s == nil {
		return nil
	}
	raw, err := proto.Marshal(s)
	if err != nil {
		return nil
	}
	return raw
}
