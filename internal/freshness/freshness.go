// Package freshness is the freshness of the manifest (ADR-0043, question 149, finding F06 of the security review):
// each hour, the voters sign "manifest version N is current at time T". A statement is valid with the signatures of
// more than half of the voters of version N. An agent whose newest statement is older than 7 days asks each node
// and alerts: a removed or compromised node can not keep its agents on an old manifest for long.
package freshness

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Interval is the time between two statements; MaxAge is the age at which an agent alerts.
const (
	Interval = time.Hour
	MaxAge   = 7 * 24 * time.Hour
	// skew is the difference between the time of a statement and the clock of a voter that signs it: up to skew in
	// the past, up to ahead in the future (S-184: a time ahead would end a waiting time early).
	skew  = 2 * time.Hour
	ahead = 10 * time.Minute
)

// Hour returns the start of the hour of t, in ms.
func Hour(t time.Time) int64 { return t.Truncate(Interval).UnixMilli() }

// Body returns the body of a statement.
func Body(fingerprint []byte, version uint64, timeMs int64) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(&signv1.ManifestFreshness{Version: 1,
		NetworkFingerprint: fingerprint, ManifestVersion: version, TimeMs: timeMs})
}

// parse returns the statement of a body.
func parse(body []byte) (*signv1.ManifestFreshness, error) {
	f := &signv1.ManifestFreshness{}
	if err := proto.Unmarshal(body, f); err != nil {
		return nil, err
	}
	if f.GetVersion() != 1 {
		return nil, fmt.Errorf("freshness: version %d", f.GetVersion())
	}
	return f, nil
}

// Answer is the signature of a voter for a statement that another node asks for: only for the own network, the
// newest manifest of the voter, and a time at the start of an hour near its clock. nil: no signature.
func Answer(s sign.Signer, fingerprint []byte, current uint64, now time.Time, body []byte) *signv1.Signed {
	f, err := parse(body)
	if err != nil || !bytes.Equal(f.GetNetworkFingerprint(), fingerprint) || f.GetManifestVersion() != current {
		return nil
	}
	t := time.UnixMilli(f.GetTimeMs())
	if d := t.Sub(now); f.GetTimeMs()%Interval.Milliseconds() != 0 || d > ahead || -d > skew {
		return nil
	}
	signed, err := sign.Sign(sign.PurposeFreshness, body, s)
	if err != nil {
		return nil
	}
	return signed
}

// Merge adds the signatures of more statements with the same body to s.
func Merge(s *signv1.Signed, more ...*signv1.Signed) *signv1.Signed {
	out := proto.Clone(s).(*signv1.Signed)
	seen := map[string]bool{}
	for _, sig := range out.GetSignatures() {
		seen[string(sig.GetKeyId())] = true
	}
	for _, m := range more {
		if m == nil || !bytes.Equal(m.GetBody(), s.GetBody()) {
			continue
		}
		for _, sig := range m.GetSignatures() {
			if !seen[string(sig.GetKeyId())] {
				seen[string(sig.GetKeyId())] = true
				out.Signatures = append(out.Signatures, sig)
			}
		}
	}
	return out
}

// Verify checks a statement for the manifest m (its version, its network, more than half of its voters) and returns
// its time.
func Verify(s *signv1.Signed, fingerprint []byte, m *signv1.Manifest) (time.Time, error) {
	if s == nil {
		return time.Time{}, errors.New("freshness: no statement")
	}
	voters := manifest.VoterIdentities(m) // the node keys, not the vote keys (ADR-0048)
	if err := sign.VerifyThreshold(sign.PurposeFreshness, s, voters, sign.Majority(len(voters))); err != nil {
		return time.Time{}, fmt.Errorf("freshness: %w", err)
	}
	f, err := parse(s.GetBody())
	if err != nil {
		return time.Time{}, err
	}
	if !bytes.Equal(f.GetNetworkFingerprint(), fingerprint) || f.GetManifestVersion() != m.GetVersion() {
		return time.Time{}, errors.New("freshness: another network or manifest version")
	}
	return time.UnixMilli(f.GetTimeMs()), nil
}

// Keeper makes the statements of a node: each minute it checks whether its newest statement is for the newest
// manifest and the current hour; else it signs the statement, asks the other voters for their signatures, and keeps
// the newest valid statement for the agents. Thus a new manifest gets its statement within some minutes.
type Keeper struct {
	Signer      sign.Signer
	Fingerprint []byte
	NodeID      string
	Manifest    func() *signv1.Manifest // the newest manifest of the node
	// Ask asks a node for its signature of the body (cluster.Dialer.Freshness).
	Ask func(ctx context.Context, nodeID string, body []byte) ([]byte, error)
	Now func() time.Time
	Log *slog.Logger

	mu      sync.Mutex
	newest  *signv1.Signed
	at      time.Time
	version uint64 // the manifest version of newest
}

// check is the time between two checks of the keeper.
const check = time.Minute

// Run makes the statements until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	for {
		if m := k.Manifest(); m != nil && k.due(m.GetVersion()) {
			k.Round(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(check):
		}
	}
}

// due reports whether the newest statement is not for the manifest version or not for the current hour.
func (k *Keeper) due(version uint64) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.newest == nil || k.version != version || k.at.UnixMilli() < Hour(k.Now())
}

// Round makes the statement of the current hour and reports whether it is valid.
func (k *Keeper) Round(ctx context.Context) bool {
	m := k.Manifest()
	if m == nil {
		return false
	}
	now := k.Now()
	body, err := Body(k.Fingerprint, m.GetVersion(), Hour(now))
	if err != nil {
		return false
	}
	var parts []*signv1.Signed
	if own := Answer(k.Signer, k.Fingerprint, m.GetVersion(), now, body); own != nil {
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
			k.Log.Info("freshness: no signature of a voter", "node", n.GetId(), "manifest_version", m.GetVersion(),
				"error", err)
			continue
		}
		// S-166: only the valid signatures of the voters; a bad one would make the merged statement fail.
		s = sign.Filter(sign.PurposeFreshness, s, manifest.VoterIdentities(m))
		if s == nil || !bytes.Equal(s.GetBody(), body) {
			k.Log.Warn("freshness: the answer of a voter has no valid signature", "node", n.GetId(),
				"manifest_version", m.GetVersion())
			continue
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return false
	}
	st := Merge(parts[0], parts[1:]...)
	t, err := Verify(st, k.Fingerprint, m)
	if err != nil {
		k.Log.Info("freshness statement not valid yet", "manifest_version", m.GetVersion(), "error", err)
		return false
	}
	k.mu.Lock()
	if k.newest == nil || m.GetVersion() > k.version || !t.Before(k.at) {
		k.newest, k.at, k.version = st, t, m.GetVersion()
	}
	k.mu.Unlock()
	return true
}

// Get returns the newest valid statement (nil: none).
func (k *Keeper) Get() *signv1.Signed {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.newest
}

// AnswerRaw is the answer of this node to another node (cluster.Mux.ServeFresh).
func (k *Keeper) AnswerRaw(body []byte) []byte {
	m := k.Manifest()
	if m == nil {
		return nil
	}
	s := Answer(k.Signer, k.Fingerprint, m.GetVersion(), k.Now(), body)
	if s == nil {
		return nil
	}
	raw, err := proto.Marshal(s)
	if err != nil {
		return nil
	}
	return raw
}
