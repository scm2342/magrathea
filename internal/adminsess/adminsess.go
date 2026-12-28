// Package adminsess is the statement of the voters about an open session of an admin under a debug grant of the
// generator version 3 (release 0.53, plan 65 §5, question 561): each hour, the voters sign "the session of an admin
// on device D that started at S, with the end, the scopes and the MCP flag, under the version H of the debug grant,
// is open in the state of network N at manifest version V, at hour T". A voter signs only a session of its replicated
// state. A statement is valid with the signatures of more than half of the voters of version V. The agent of the
// device answers in such a session only with a statement of at most MaxAge: one server node can not open a session
// alone. The end needs no statement: an honest node shows no session after it (the agent ends it at once), and
// without a renewal the session stops after MaxAge. The form is the statement of the credential key (ADR-0078).
package adminsess

import (
	"bytes"
	"context"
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
	// MaxAge is the age at which the agent refuses a statement: a session that the voters do not sign again stops.
	MaxAge = 3 * time.Hour
	// skew is the age of an hour that a voter still signs.
	skew = 2 * time.Hour
	// voterAhead and agentAhead are the time that a statement can be ahead of the clock of a voter and of an agent.
	voterAhead = 10 * time.Minute
	agentAhead = 30 * time.Minute
)

// ErrNoStatement: the node gave no statement of the voters.
var ErrNoStatement = errors.New("no statement of the voters for the session of the admin (update all server nodes; " +
	"without quorum no session of an admin starts)")

// Hour returns the start of the hour of t, in ms.
func Hour(t time.Time) int64 { return t.Truncate(Interval).UnixMilli() }

// Body returns the body of the statement of the session s (its device, start, end, scopes, MCP and grant hash).
func Body(fingerprint []byte, version uint64, s *signv1.AdminSessionStatement, timeMs int64) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(&signv1.AdminSessionStatement{Version: 1,
		NetworkFingerprint: fingerprint, ManifestVersion: version, DeviceId: s.GetDeviceId(), StartMs: s.GetStartMs(),
		UntilMs: s.GetUntilMs(), Scopes: slices.Sorted(slices.Values(s.GetScopes())), Mcp: s.GetMcp(),
		GrantHash: s.GetGrantHash(), TimeMs: timeMs})
}

// Parse returns the statement of a body.
func Parse(body []byte) (*signv1.AdminSessionStatement, error) {
	st := &signv1.AdminSessionStatement{}
	if err := proto.Unmarshal(body, st); err != nil {
		return nil, err
	}
	if st.GetVersion() != 1 {
		return nil, fmt.Errorf("adminsess: version %d", st.GetVersion())
	}
	if st.GetDeviceId() == "" || st.GetStartMs() <= 0 || st.GetUntilMs() <= st.GetStartMs() || len(st.GetGrantHash()) != 32 {
		return nil, errors.New("adminsess: an incomplete session")
	}
	return st, nil
}

// same reports whether a and b are the same session: the device, the start, the end, the scopes, MCP, the grant.
func same(a, b *signv1.AdminSessionStatement) bool {
	return a.GetDeviceId() == b.GetDeviceId() && a.GetStartMs() == b.GetStartMs() && a.GetUntilMs() == b.GetUntilMs() &&
		slices.Equal(slices.Sorted(slices.Values(a.GetScopes())), slices.Sorted(slices.Values(b.GetScopes()))) &&
		a.GetMcp() == b.GetMcp() && bytes.Equal(a.GetGrantHash(), b.GetGrantHash())
}

// Answer is the signature of a voter for a statement that another node asks for: only for the own network, the
// newest manifest of the voter, a session that its state has (sessions: the open sessions of the state), and a time
// at the start of an hour near its clock. nil: no signature.
func Answer(s sign.Signer, fingerprint []byte, current uint64, sessions []*signv1.AdminSessionStatement, now time.Time,
	body []byte) *signv1.Signed {
	st, err := Parse(body)
	if err != nil || !bytes.Equal(st.GetNetworkFingerprint(), fingerprint) || st.GetManifestVersion() != current ||
		!slices.ContainsFunc(sessions, func(o *signv1.AdminSessionStatement) bool { return same(st, o) }) {
		return nil
	}
	t := time.UnixMilli(st.GetTimeMs())
	if st.GetTimeMs()%Interval.Milliseconds() != 0 || now.Sub(t) > skew || t.Sub(now) > voterAhead {
		return nil
	}
	signed, err := sign.Sign(sign.PurposeAdminSession, body, s)
	if err != nil {
		return nil
	}
	return signed
}

// Verify checks a statement for the manifest m (its version, its network, more than half of its voters) and the
// device at the time now (at most MaxAge old), and returns the session.
func Verify(s *signv1.Signed, fingerprint []byte, m *signv1.Manifest, deviceID string, now time.Time) (*signv1.AdminSessionStatement, error) {
	if s == nil || len(s.GetBody()) == 0 {
		return nil, ErrNoStatement
	}
	st, err := Parse(s.GetBody())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(st.GetNetworkFingerprint(), fingerprint) {
		return nil, errors.New("adminsess: the statement is for another network")
	}
	if st.GetManifestVersion() != m.GetVersion() {
		return nil, fmt.Errorf("adminsess: the statement is for the manifest version %d (this device: %d)",
			st.GetManifestVersion(), m.GetVersion())
	}
	if st.GetDeviceId() != deviceID {
		return nil, errors.New("adminsess: the statement is for another device")
	}
	voters := manifest.VoterIdentities(m)
	if err := sign.VerifyThreshold(sign.PurposeAdminSession, s, voters, sign.Majority(len(voters))); err != nil {
		return nil, fmt.Errorf("adminsess: %w", err)
	}
	t := time.UnixMilli(st.GetTimeMs())
	if now.Sub(t) > MaxAge || t.Sub(now) > agentAhead {
		return nil, fmt.Errorf("adminsess: the statement of %s is too old or in the future", t.UTC().Format(time.RFC3339))
	}
	return st, nil
}

// Keeper makes the statements of a node: each minute, for each open session of an admin under a grant of the
// version 3 in its state, the statement of the current hour with the signatures of the other voters. The long-poll of
// the device gives the newest one (Get).
type Keeper struct {
	Signer      sign.Signer
	Fingerprint []byte
	NodeID      string
	Manifest    func() *signv1.Manifest // the newest manifest of the node
	// Sessions returns the open sessions of the admins under a grant of the version 3 in the state of the node.
	Sessions func(ctx context.Context) ([]*signv1.AdminSessionStatement, error)
	// Ask asks a node for its signature of the body (cluster.Dialer.AdminSession).
	Ask func(ctx context.Context, nodeID string, body []byte) ([]byte, error)
	Now func() time.Time
	Log *slog.Logger

	round  sync.Mutex // one round at a time
	mu     sync.Mutex
	newest map[string]kept // by device
}

type kept struct {
	session *signv1.AdminSessionStatement
	signed  *signv1.Signed
	at      int64 // the hour (ms)
	version uint64
}

// check is the time between two rounds.
const check = time.Minute

// Run makes the statements until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	for {
		k.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(check):
		}
	}
}

// Round makes the statement of the current hour of each open session when it is due, and drops the statements of
// the sessions that are not open any more.
func (k *Keeper) Round(ctx context.Context) {
	k.round.Lock()
	defer k.round.Unlock()
	m := k.Manifest()
	if m == nil {
		return
	}
	sessions, err := k.Sessions(ctx)
	if err != nil {
		k.Log.Warn("admin session statements: the sessions of the state", "error", err)
		return
	}
	now := k.Now()
	hour := Hour(now)
	next := map[string]kept{}
	k.mu.Lock()
	old := k.newest
	k.mu.Unlock()
	for _, s := range sessions {
		if c, ok := old[s.GetDeviceId()]; ok && same(c.session, s) && c.at >= hour && c.version == m.GetVersion() {
			next[s.GetDeviceId()] = c
			continue
		}
		if signed := k.statement(ctx, m, sessions, s, now, hour); signed != nil {
			next[s.GetDeviceId()] = kept{session: proto.CloneOf(s), signed: signed, at: hour, version: m.GetVersion()}
		}
	}
	k.mu.Lock()
	k.newest = next
	k.mu.Unlock()
}

// statement signs the statement of the session s and asks the other voters; nil: no valid statement.
func (k *Keeper) statement(ctx context.Context, m *signv1.Manifest, sessions []*signv1.AdminSessionStatement,
	s *signv1.AdminSessionStatement, now time.Time, hour int64) *signv1.Signed {
	body, err := Body(k.Fingerprint, m.GetVersion(), s, hour)
	if err != nil {
		return nil
	}
	var parts []*signv1.Signed
	if own := Answer(k.Signer, k.Fingerprint, m.GetVersion(), sessions, now, body); own != nil {
		parts = append(parts, own)
	} else {
		k.Log.Warn("admin session statement: no own signature", "device", s.GetDeviceId())
	}
	// S-514: all voters at the same time: a voter that does not answer delays the statement by one timeout at most.
	answers := make([]*signv1.Signed, len(m.GetNodes()))
	var wg sync.WaitGroup
	for i, n := range m.GetNodes() {
		if n.GetId() == k.NodeID || n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
			continue
		}
		wg.Go(func() { answers[i] = k.ask(ctx, m, n.GetId(), s.GetDeviceId(), body) })
	}
	wg.Wait()
	for _, a := range answers {
		if a != nil {
			parts = append(parts, a)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	st := freshness.Merge(parts[0], parts[1:]...)
	if _, err := Verify(st, k.Fingerprint, m, s.GetDeviceId(), now); err != nil {
		k.Log.Info("admin session statement not valid", "device", s.GetDeviceId(), "error", err)
		return nil
	}
	return st
}

// ask asks the voter for its signature of the body; nil: no valid signature.
func (k *Keeper) ask(ctx context.Context, m *signv1.Manifest, node, device string, body []byte) *signv1.Signed {
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := k.Ask(actx, node, body)
	a := &signv1.Signed{}
	if err != nil || raw == nil || proto.Unmarshal(raw, a) != nil {
		k.Log.Info("admin session statement: no signature of a voter", "node", node, "device", device, "error", err)
		return nil
	}
	// As S-166: only the valid signatures of the voters; a bad one would make the merged statement fail.
	a = sign.Filter(sign.PurposeAdminSession, a, manifest.VoterIdentities(m))
	if a == nil || !bytes.Equal(a.GetBody(), body) {
		k.Log.Warn("admin session statement: the answer of a voter has no valid signature", "node", node)
		return nil
	}
	return a
}

// Get returns the newest valid statement of the session of the device (nil: none).
func (k *Keeper) Get(deviceID string) *signv1.Signed {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.newest[deviceID].signed
}

// Ensure returns the statement of the session of the device with the start startMs, with a round first when the
// keeper has none for this session (a session that started some seconds before: the first query of the admin follows
// at once; the keeper can still have the statement of an earlier session of the device).
func (k *Keeper) Ensure(ctx context.Context, deviceID string, startMs int64) *signv1.Signed {
	k.mu.Lock()
	c := k.newest[deviceID]
	k.mu.Unlock()
	if c.signed != nil && c.session.GetStartMs() == startMs {
		return c.signed
	}
	k.Round(ctx)
	return k.Get(deviceID)
}

// AnswerRaw is the answer of this node to another node (cluster.Mux.ServeAdminSession).
func (k *Keeper) AnswerRaw(ctx context.Context, body []byte) []byte {
	m := k.Manifest()
	if m == nil {
		return nil
	}
	sessions, err := k.Sessions(ctx)
	if err != nil {
		return nil
	}
	s := Answer(k.Signer, k.Fingerprint, m.GetVersion(), sessions, k.Now(), body)
	if s == nil {
		return nil
	}
	raw, err := proto.Marshal(s)
	if err != nil {
		return nil
	}
	return raw
}
