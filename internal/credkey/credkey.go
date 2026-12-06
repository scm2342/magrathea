// Package credkey is the statement of the voters about the credential key of the network (ADR-0078, S-157): each
// hour, the voters sign "the public credential key of network N at manifest version V is K, at hour T". A voter
// signs only the key of its replicated state, and not while a new key is due. A statement is valid with the
// signatures of more than half of the voters of version V. The agent checks it; the frontends encrypt secrets only
// to its key. Thus one server node that is not a credential node can not give its own key to the frontends.
package credkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	// MaxAge is the age at which the agent refuses a statement: after a new key, an old statement of the old key
	// stops to be valid.
	MaxAge = 3 * time.Hour
	// skew is the age of an hour that a voter still signs.
	skew = 2 * time.Hour
	// voterAhead and agentAhead are the time that a statement can be ahead of the clock of a voter (the clocks of
	// the nodes) and of an agent (the clock error of a device, plans/08). Not more (S-172): a statement must not live
	// longer than MaxAge.
	voterAhead = 10 * time.Minute
	agentAhead = 30 * time.Minute
)

// Errors of Verify.
var (
	ErrNoStatement = errors.New("the server nodes gave no statement of the voters for the credential key: " +
		"update all server nodes, then wait some minutes")
	ErrOtherVersion = errors.New("credkey: the statement is for another manifest version")
)

// Hour returns the start of the hour of t, in ms.
func Hour(t time.Time) int64 { return t.Truncate(Interval).UnixMilli() }

// Body returns the body of a statement.
func Body(fingerprint []byte, version uint64, pub []byte, timeMs int64) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(&signv1.CredentialKeyStatement{Version: 1,
		NetworkFingerprint: fingerprint, ManifestVersion: version, CredentialPubkey: pub, TimeMs: timeMs})
}

// Parse returns the statement of a body.
func Parse(body []byte) (*signv1.CredentialKeyStatement, error) {
	st := &signv1.CredentialKeyStatement{}
	if err := proto.Unmarshal(body, st); err != nil {
		return nil, err
	}
	if st.GetVersion() != 1 {
		return nil, fmt.Errorf("credkey: version %d", st.GetVersion())
	}
	if len(st.GetCredentialPubkey()) != 32 {
		return nil, errors.New("credkey: key size")
	}
	return st, nil
}

// Answer is the signature of a voter for a statement that another node asks for: only for the own network, the
// newest manifest of the voter, the key of its state (key; nil: no key, or a new key is due), and a time at the
// start of an hour near its clock. nil: no signature.
func Answer(s sign.Signer, fingerprint []byte, current uint64, key []byte, now time.Time, body []byte) *signv1.Signed {
	st, err := Parse(body)
	if err != nil || len(key) != 32 || !bytes.Equal(st.GetNetworkFingerprint(), fingerprint) ||
		st.GetManifestVersion() != current || !bytes.Equal(st.GetCredentialPubkey(), key) {
		return nil
	}
	t := time.UnixMilli(st.GetTimeMs())
	if st.GetTimeMs()%Interval.Milliseconds() != 0 || now.Sub(t) > skew || t.Sub(now) > voterAhead {
		return nil
	}
	signed, err := sign.Sign(sign.PurposeCredentialKey, body, s)
	if err != nil {
		return nil
	}
	return signed
}

// Verify checks a statement for the manifest m (its version, its network, more than half of its voters) at the time
// now (at most MaxAge old), and returns the key. A statement for another manifest version gives ErrOtherVersion.
func Verify(s *signv1.Signed, fingerprint []byte, m *signv1.Manifest, now time.Time) (*[32]byte, error) {
	if s == nil || len(s.GetBody()) == 0 {
		return nil, ErrNoStatement
	}
	st, err := Parse(s.GetBody())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(st.GetNetworkFingerprint(), fingerprint) {
		return nil, errors.New("credkey: the statement is for another network")
	}
	if st.GetManifestVersion() != m.GetVersion() {
		return nil, fmt.Errorf("%w (%d, the manifest of this device: %d)", ErrOtherVersion, st.GetManifestVersion(),
			m.GetVersion())
	}
	voters := manifest.VoterIdentities(m) // the node keys, as the freshness statement
	if err := sign.VerifyThreshold(sign.PurposeCredentialKey, s, voters, sign.Majority(len(voters))); err != nil {
		return nil, fmt.Errorf("credkey: %w", err)
	}
	t := time.UnixMilli(st.GetTimeMs())
	if now.Sub(t) > MaxAge || t.Sub(now) > agentAhead {
		return nil, fmt.Errorf("credkey: the statement of %s is too old or in the future", t.UTC().Format(time.RFC3339))
	}
	var key [32]byte
	copy(key[:], st.GetCredentialPubkey())
	return &key, nil
}

// Version returns the manifest version of a statement (0: not a statement).
func Version(s *signv1.Signed) uint64 {
	st, err := Parse(s.GetBody())
	if err != nil {
		return 0
	}
	return st.GetManifestVersion()
}

// Keeper makes the statements of a node: each minute it checks whether its newest statement is for the newest
// manifest, the key of the state and the current hour; else it signs the statement, asks the other voters for
// their signatures, and keeps the newest valid statement for GetCredentialKey.
type Keeper struct {
	Signer      sign.Signer
	Fingerprint []byte
	NodeID      string
	Manifest    func() *signv1.Manifest // the newest manifest of the node
	// Key returns the credential key of the state; nil: the state has no key, or a new key is due.
	Key func(ctx context.Context) []byte
	// Ask asks a node for its signature of the body (cluster.Dialer.CredentialKey).
	Ask func(ctx context.Context, nodeID string, body []byte) ([]byte, error)
	Now func() time.Time
	Log *slog.Logger

	mu      sync.Mutex
	newest  *signv1.Signed
	at      int64 // the hour of newest (ms)
	version uint64
	key     []byte
}

// check is the time between two checks of the keeper; retry is the time after a round without a valid statement
// (the first key of a new network, a new key): the frontends wait for it.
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

// Round makes the statement of the current hour when it is due, and reports whether the node has a valid one.
func (k *Keeper) Round(ctx context.Context) bool {
	m := k.Manifest()
	if m == nil {
		return false
	}
	key := k.Key(ctx)
	if len(key) != 32 {
		k.drop()
		return false
	}
	now := k.Now()
	hour := Hour(now)
	k.mu.Lock()
	fresh := k.newest != nil && k.version == m.GetVersion() && bytes.Equal(k.key, key) && k.at >= hour
	k.mu.Unlock()
	if fresh {
		return true
	}
	body, err := Body(k.Fingerprint, m.GetVersion(), key, hour)
	if err != nil {
		return false
	}
	var parts []*signv1.Signed
	if own := Answer(k.Signer, k.Fingerprint, m.GetVersion(), key, now, body); own != nil {
		parts = append(parts, own)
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
			k.Log.Info("credential key statement: no signature of a voter", "node", n.GetId(),
				"manifest_version", m.GetVersion(), "error", err)
			continue
		}
		// S-166: only the valid signatures of the voters; a bad one would make the merged statement fail.
		s = sign.Filter(sign.PurposeCredentialKey, s, manifest.VoterIdentities(m))
		if s == nil || !bytes.Equal(s.GetBody(), body) {
			k.Log.Warn("credential key statement: the answer of a voter has no valid signature", "node", n.GetId(),
				"manifest_version", m.GetVersion())
			continue
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return false
	}
	st := freshness.Merge(parts[0], parts[1:]...)
	if _, err := Verify(st, k.Fingerprint, m, now); err != nil {
		k.Log.Info("credential key statement not valid yet", "manifest_version", m.GetVersion(), "error", err)
		return false
	}
	k.mu.Lock()
	k.newest, k.at, k.version, k.key = st, hour, m.GetVersion(), key
	k.mu.Unlock()
	return true
}

// drop forgets the statement: the state has no key, or a new key is due.
func (k *Keeper) drop() {
	k.mu.Lock()
	k.newest, k.key = nil, nil
	k.mu.Unlock()
}

// Get returns the newest valid statement (nil: none).
func (k *Keeper) Get() *signv1.Signed {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.newest
}

// AnswerRaw is the answer of this node to another node (cluster.Mux.ServeCredentialKey).
func (k *Keeper) AnswerRaw(ctx context.Context, body []byte) []byte {
	m := k.Manifest()
	if m == nil {
		return nil
	}
	s := Answer(k.Signer, k.Fingerprint, m.GetVersion(), k.Key(ctx), k.Now(), body)
	if s == nil {
		return nil
	}
	raw, err := proto.Marshal(s)
	if err != nil {
		return nil
	}
	return raw
}
