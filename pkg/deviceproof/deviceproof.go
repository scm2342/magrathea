// Package deviceproof verifies the proof of the device ID of a Magrathea device (the text MGD1:…) offline: another
// system (the audience, for example a device management system) learns which device of the network it talks to.
//
// The agent of the device makes the proof with `magrathea device prove`, after the consent of its user for the
// audience. The proof has two parts:
//
//   - the body, signed by the signing key of the device: the network ID, the device ID, the key epoch, the audience,
//     the data (32 bytes that the other system gives, for example the SHA-256 of its own key of the device), the nonce
//     of the other system and the time of the device;
//   - the statements of the voters of the network: "the device has this signing key with this key epoch", each signed
//     by the vote key of a voter.
//
// The Verifier checks the manifest chain from the pinned network fingerprint (it keeps the longest chain that it saw
// and refuses a shorter one), the statements of a majority of the voters of the current manifest on the same key and
// key epoch (not expired), the signature of the device with this key, the network, the audience, the data, the time
// and the nonce (each nonce one time). Give your nonce to VerifyNonce: only then a proof is the answer to your own
// request. Each failure is an *Error with a Reason. No field of the proof is given before
// all checks pass.
//
// A proof says "this device had this key at the time of the proof", not "this device is active": the other system
// reads the state of the device (the ListScope call of a gatekeeper). The device ID stays the same across a key
// rotation (a higher key epoch); a new join gives a new device ID.
//
// The package uses the Go standard library, protobuf and the minimal packages of Magrathea for the signatures and the
// manifest chain. The API has version 0: no promise of compatibility before 1.0.
package deviceproof

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"google.golang.org/protobuf/proto"
)

const (
	// Prefix is the prefix of the text of a proof.
	Prefix = "MGD1:"
	// Version is the version of the body of a proof and of a statement of a device key.
	Version = 1
	// DataSize is the size of the data of a proof (a SHA-256).
	DataSize = sha256.Size
	// MinNonce and MaxNonce are the limits of the size of the nonce (bytes).
	MinNonce = 16
	MaxNonce = 64
	// MaxProof is the maximum size of the text of a proof (bytes).
	MaxProof = 64 << 10
	// MaxStatements is the maximum number of statements in a proof.
	MaxStatements = 64
	// DefaultMaxAge is the default of Policy.MaxAge.
	DefaultMaxAge = 5 * time.Minute
	// Future is the largest time of a proof after the clock of the verifier.
	Future = time.Minute
	// MaxChain is the maximum size of the chain file (bytes).
	MaxChain = signed.MaxChain
)

// Reason is the reason code of a refused proof.
type Reason string

// The reason codes.
const (
	// ReasonBadFormat: the text is not a proof (the prefix, the base64, the message, the sizes, the version).
	ReasonBadFormat Reason = "bad-format"
	// ReasonOldReader: the proof or a statement has a newer version: update the verifier.
	ReasonOldReader Reason = "old-reader"
	// ReasonBadChain: the chain does not lead to the pin.
	ReasonBadChain Reason = "bad-chain"
	// ReasonShorterChain: the chain is shorter than a chain that the verifier saw, or it does not continue it.
	ReasonShorterChain Reason = "shorter-chain"
	// ReasonNoMajority: no majority of the voters of the current manifest signed the key of the device (not expired).
	ReasonNoMajority Reason = "no-majority"
	// ReasonBadSignature: the signature of the device is not valid for the key of the statements.
	ReasonBadSignature Reason = "bad-signature"
	// ReasonWrongNetwork: the proof or a statement is for another network than the chain.
	ReasonWrongNetwork Reason = "wrong-network"
	// ReasonWrongAudience: the proof is for another audience.
	ReasonWrongAudience Reason = "wrong-audience"
	// ReasonWrongData: the data of the proof is not the data of the verifier.
	ReasonWrongData Reason = "wrong-data"
	// ReasonOld: the proof is older than MaxAge.
	ReasonOld Reason = "old"
	// ReasonFuture: the time of the proof is more than Future after the clock of the verifier.
	ReasonFuture Reason = "future"
	// ReasonWrongNonce: the nonce of the proof is not the nonce that this system gave (VerifyNonce).
	ReasonWrongNonce Reason = "wrong-nonce"
	// ReasonReplay: the nonce was used before.
	ReasonReplay Reason = "replay"
)

// Error is the error of a refused proof.
type Error struct {
	Reason Reason
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "deviceproof: " + string(e.Reason)
	}
	return "deviceproof: " + string(e.Reason) + ": " + e.Detail
}

// ReasonOf returns the reason code of an error of this package: empty for nil, ReasonBadFormat for another error.
func ReasonOf(err error) Reason {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ReasonBadFormat
}

func fail(r Reason, format string, args ...any) *Error {
	return &Error{Reason: r, Detail: fmt.Sprintf(format, args...)}
}

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CheckAudience checks the name of an audience: a DNS label (a-z, 0-9 and -, at most 63 characters).
func CheckAudience(a string) error {
	if !label.MatchString(a) {
		return fmt.Errorf("deviceproof: the audience %q is not a DNS label (a-z, 0-9 and -, at most 63 characters)", a)
	}
	return nil
}

// CheckRequest checks the audience, the data and the nonce of a proof.
func CheckRequest(audience string, data, nonce []byte) error {
	if err := CheckAudience(audience); err != nil {
		return err
	}
	if len(data) != DataSize {
		return fmt.Errorf("deviceproof: the data has %d bytes, not %d (a SHA-256)", len(data), DataSize)
	}
	if len(nonce) < MinNonce || len(nonce) > MaxNonce {
		return fmt.Errorf("deviceproof: the nonce has %d bytes (%d to %d)", len(nonce), MinNonce, MaxNonce)
	}
	return nil
}

// Encode returns the text of a proof.
func Encode(p *signv1.DeviceProof) (string, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	if err != nil {
		return "", err
	}
	text := Prefix + base64.RawURLEncoding.EncodeToString(b)
	if len(text) > MaxProof {
		return "", fmt.Errorf("deviceproof: the proof has %d bytes (at most %d)", len(text), MaxProof)
	}
	return text, nil
}

// Make signs the body with the signing key of the device and returns the text of the proof with the statements. It is
// for the agent of Magrathea (and for tests); a verifier does not need it.
func Make(s sign.Signer, body *signv1.DeviceProofBody, statements []*signv1.Signed) (string, error) {
	signedBody, err := sign.SignMessage(sign.PurposeDeviceProof, body, s)
	if err != nil {
		return "", err
	}
	return Encode(&signv1.DeviceProof{Body: signedBody, KeyStatements: statements})
}

// Decode returns the message of the text of a proof (not verified).
func Decode(text string) (*signv1.DeviceProof, error) {
	text = strings.TrimSpace(text)
	if len(text) > MaxProof {
		return nil, fail(ReasonBadFormat, "the proof has %d bytes (at most %d)", len(text), MaxProof)
	}
	rest, ok := strings.CutPrefix(text, Prefix)
	if !ok {
		return nil, fail(ReasonBadFormat, "the proof does not start with %s", Prefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return nil, fail(ReasonBadFormat, "the proof is not base64url")
	}
	p := &signv1.DeviceProof{}
	if err := proto.Unmarshal(b, p); err != nil {
		return nil, fail(ReasonBadFormat, "the proof is not valid")
	}
	if p.GetBody() == nil || len(p.GetKeyStatements()) == 0 || len(p.GetKeyStatements()) > MaxStatements {
		return nil, fail(ReasonBadFormat, "the proof has no body, or 0 or more than %d statements", MaxStatements)
	}
	return p, nil
}

// Nonces records the used nonces. Use returns an error when the nonce was used; else it records it until until.
type Nonces interface {
	Use(nonce []byte, until time.Time) error
}

// ErrUsed is the error of Nonces.Use for a used nonce.
var ErrUsed = errors.New("deviceproof: the nonce was used")

// Policy is the configuration of a Verifier.
type Policy struct {
	// Pin is the pinned network fingerprint (64 hex digits): the SHA-256 of the body of manifest version 1.
	Pin string
	// Chain is the chain file: base64 of the message ManifestChain (the GetChain call of a gatekeeper, or `magrathea
	// gatekeeper chain`).
	Chain []byte
	// Audience is the name of this system (a DNS label): a proof for another audience is refused.
	Audience string
	// MaxAge is the largest age of a proof; 0: DefaultMaxAge.
	MaxAge time.Duration
	// Nonces records the used nonces; nil: a store in memory (the nonces of MaxAge plus Future).
	Nonces Nonces
	// Now is the clock; nil: time.Now.
	Now func() time.Time
}

// Result is a verified proof.
type Result struct {
	NetworkID string
	DeviceID  string
	KeyEpoch  uint64
	KeyID     string    // base64url of the key ID of the signing key of the device
	Time      time.Time // the time of the proof (the clock of the device)
	Voters    []string  // the IDs of the voters whose statements count
}

// Verifier verifies proofs. It is safe for concurrent use.
type Verifier struct {
	pin      []byte
	audience string
	maxAge   time.Duration
	nonces   Nonces
	now      func() time.Time

	mu    sync.Mutex
	chain *chain
}

// chain is the part of a verified manifest chain that the verifier needs.
type chain struct {
	version   uint64
	hashes    [][32]byte // the SHA-256 of the body of each manifest, from version 1
	networkID string
	voters    sign.KeySet           // the vote keys of the voters of the current manifest
	nodes     map[sign.KeyID]string // the node ID of each vote key
	count     int                   // the number of the voters
}

// New returns a Verifier for the policy p. It verifies the chain from the pin.
func New(p Policy) (*Verifier, error) {
	pin, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(p.Pin)))
	if err != nil || len(pin) != sha256.Size {
		return nil, fail(ReasonBadChain, "the pin is not a fingerprint of 64 hex digits")
	}
	if err := CheckAudience(p.Audience); err != nil {
		return nil, fail(ReasonWrongAudience, "%v", err)
	}
	v := &Verifier{pin: pin, audience: p.Audience, maxAge: p.MaxAge, nonces: p.Nonces, now: p.Now}
	if v.maxAge <= 0 {
		v.maxAge = DefaultMaxAge
	}
	if v.now == nil {
		v.now = time.Now
	}
	if v.nonces == nil {
		v.nonces = NewMemoryNonces(v.now)
	}
	if err := v.SetChain(p.Chain); err != nil {
		return nil, err
	}
	return v, nil
}

// SetChain verifies a new chain file from the pin and uses it for the next proofs (for example after a new manifest).
// The verifier keeps the longest chain that it saw: a chain with a lower version, or one that does not continue the
// chain of the verifier, is refused (an old chain with old voters does not come back). After an error, the Verifier
// keeps its chain.
func (v *Verifier) SetChain(file []byte) error {
	c, err := parseChain(file, v.pin)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if old := v.chain; old != nil {
		if c.version < old.version || c.hashes[old.version-1] != old.hashes[old.version-1] {
			return fail(ReasonShorterChain, "the chain has version %d; the verifier has version %d", c.version, old.version)
		}
	}
	v.chain = c
	return nil
}

// ChainVersion returns the version of the current manifest of the chain of the verifier.
func (v *Verifier) ChainVersion() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.chain.version
}

func parseChain(file, pin []byte) (*chain, error) {
	ms, err := signed.ParseChain(file)
	if err != nil {
		return nil, fail(ReasonBadChain, "%v", err)
	}
	c, err := manifest.New(ms[0], pin)
	if err != nil {
		return nil, fail(ReasonBadChain, "the chain does not lead to the pinned network: %v", err)
	}
	for _, m := range ms[1:] {
		if err := c.Append(m); err != nil {
			return nil, fail(ReasonBadChain, "the chain: %v", err)
		}
	}
	cur := c.Current()
	out := &chain{version: cur.GetVersion(), networkID: cur.GetNetworkId(), voters: sign.KeySet{},
		nodes: map[sign.KeyID]string{}}
	for _, m := range ms {
		out.hashes = append(out.hashes, sha256.Sum256(m.GetBody()))
	}
	if uint64(len(out.hashes)) != out.version {
		return nil, fail(ReasonBadChain, "the chain does not start at version 1")
	}
	for _, n := range cur.GetNodes() {
		if n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
			continue
		}
		k := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: manifest.VoteKey(n)}
		out.voters[k.ID()] = k
		out.nodes[k.ID()] = n.GetId()
		out.count++
	}
	return out, nil
}

// VerifyNonce verifies the text of a proof for the data of this system (32 bytes) and the nonce that this system gave
// for this proof (16 to 64 random bytes, new for each request). It returns the result only when all checks pass; the
// nonce is recorded only then. Use it when you know the nonce: it accepts only the answer to your own request, also
// after a restart and with more than one instance of your system.
func (v *Verifier) VerifyNonce(text string, data, nonce []byte) (*Result, error) {
	return v.verify(text, data, func(got []byte) bool { return subtle.ConstantTimeCompare(got, nonce) == 1 })
}

// Verify is VerifyNonce without the expected nonce: it refuses only a nonce that is in the store (Policy.Nonces). The
// device selects the nonce then. The default store is in memory, so another instance, or this one after a restart,
// accepts the same proof again until its MaxAge.
func (v *Verifier) Verify(text string, data []byte) (*Result, error) {
	return v.verify(text, data, func([]byte) bool { return true })
}

func (v *Verifier) verify(text string, data []byte, nonceOK func([]byte) bool) (*Result, error) {
	p, err := Decode(text)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	c := v.chain
	v.mu.Unlock()
	now := v.now()
	// The body is parsed first only to find the statements of its key; each field is checked below.
	body := &signv1.DeviceProofBody{}
	if err := proto.Unmarshal(p.GetBody().GetBody(), body); err != nil {
		return nil, fail(ReasonBadFormat, "the body is not valid")
	}
	switch {
	case body.GetVersion() > Version:
		return nil, fail(ReasonOldReader, "the proof has the version %d", body.GetVersion())
	case body.GetVersion() != Version:
		return nil, fail(ReasonBadFormat, "the proof has the version %d", body.GetVersion())
	}
	keys, err := c.statements(p.GetKeyStatements(), body, now)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(keys, func(k signedKey) bool {
		return sign.VerifyAll(sign.PurposeDeviceProof, p.GetBody(), sign.DeviceKey(k.key)) == nil
	})
	if i < 0 {
		return nil, fail(ReasonBadSignature, "the signature of the device is not valid for its key")
	}
	key, voters := keys[i].key, keys[i].voters
	t := time.UnixMilli(body.GetTimeMs())
	switch {
	case body.GetNetworkId() != c.networkID:
		return nil, fail(ReasonWrongNetwork, "the proof is for another network")
	case body.GetAudience() != v.audience:
		return nil, fail(ReasonWrongAudience, "the proof is for the audience %q", body.GetAudience())
	case len(data) != DataSize || subtle.ConstantTimeCompare(body.GetData(), data) != 1:
		return nil, fail(ReasonWrongData, "the data of the proof is not the data of the verifier")
	case len(body.GetNonce()) < MinNonce || len(body.GetNonce()) > MaxNonce:
		return nil, fail(ReasonBadFormat, "the nonce has %d bytes", len(body.GetNonce()))
	case !nonceOK(body.GetNonce()):
		return nil, fail(ReasonWrongNonce, "the nonce of the proof is not the nonce of this system")
	case t.After(now.Add(Future)):
		return nil, fail(ReasonFuture, "the time of the proof is %v after the clock", t.Sub(now))
	case t.Before(now.Add(-v.maxAge)):
		return nil, fail(ReasonOld, "the proof is %v old (at most %v)", now.Sub(t), v.maxAge)
	}
	if err := v.nonces.Use(body.GetNonce(), t.Add(v.maxAge+Future)); err != nil {
		if errors.Is(err, ErrUsed) {
			return nil, fail(ReasonReplay, "the nonce was used")
		}
		return nil, fail(ReasonReplay, "the store of the nonces: %v", err)
	}
	return &Result{NetworkID: body.GetNetworkId(), DeviceID: body.GetDeviceId(), KeyEpoch: body.GetKeyEpoch(),
		KeyID: sign.DeviceKey(key).ID().String(), Time: t, Voters: voters}, nil
}

// signedKey is a key of a device that a majority of the voters signed.
type signedKey struct {
	key    []byte
	voters []string
}

// statements returns the keys of the device of the body that a majority of the voters of the chain signed for its key
// epoch (not expired at now), with these voters, in the order of the keys.
func (c *chain) statements(list []*signv1.Signed, body *signv1.DeviceProofBody, now time.Time) ([]signedKey, error) {
	byKey := map[string]map[string]bool{} // the key -> the voters
	network := false
	for _, s := range list {
		ids, err := sign.Verify(sign.PurposeDeviceKey, s, c.voters)
		if err != nil || len(ids) != 1 {
			continue // not of exactly one voter of the current manifest
		}
		st := &signv1.DeviceKeyStatement{}
		if proto.Unmarshal(s.GetBody(), st) != nil {
			continue
		}
		if st.GetVersion() > Version {
			return nil, fail(ReasonOldReader, "a statement has the version %d", st.GetVersion())
		}
		if st.GetVersion() != Version || c.nodes[ids[0]] != st.GetVoterId() {
			continue // the voter of the statement is not the voter of the key
		}
		if st.GetNetworkId() != c.networkID {
			network = true
			continue
		}
		if st.GetDeviceId() != body.GetDeviceId() || st.GetKeyEpoch() != body.GetKeyEpoch() ||
			sign.CheckDeviceKey(st.GetSigningPubkey()) != nil || now.UnixMilli() >= st.GetValidUntilMs() ||
			st.GetTimeMs() > now.Add(Future).UnixMilli() {
			continue
		}
		k := string(st.GetSigningPubkey())
		if byKey[k] == nil {
			byKey[k] = map[string]bool{}
		}
		byKey[k][st.GetVoterId()] = true
	}
	need := sign.Majority(c.count)
	var out []signedKey
	for k, vs := range byKey {
		if len(vs) >= need {
			voters := slices.Sorted(maps.Keys(vs))
			out = append(out, signedKey{key: []byte(k), voters: voters})
		}
	}
	if len(out) > 0 {
		slices.SortFunc(out, func(a, b signedKey) int { return bytes.Compare(a.key, b.key) })
		return out, nil
	}
	if network && len(byKey) == 0 {
		return nil, fail(ReasonWrongNetwork, "the statements are for another network")
	}
	return nil, fail(ReasonNoMajority, "no majority (%d of %d voters) signed the key of the device %s with the key "+
		"epoch %d", need, c.count, body.GetDeviceId(), body.GetKeyEpoch())
}

// MaxNonces is the maximum number of the nonces of the store in memory: a full store refuses each proof (fail closed)
// until nonces end.
const MaxNonces = 1 << 20

// MemoryNonces is a store of the used nonces in memory.
type MemoryNonces struct {
	mu   sync.Mutex
	now  func() time.Time
	used map[[32]byte]time.Time
}

// NewMemoryNonces returns a store in memory with the clock now (nil: time.Now).
func NewMemoryNonces(now func() time.Time) *MemoryNonces {
	if now == nil {
		now = time.Now
	}
	return &MemoryNonces{now: now, used: map[[32]byte]time.Time{}}
}

// Use records the nonce until until; a nonce that is in the store is ErrUsed.
func (m *MemoryNonces) Use(nonce []byte, until time.Time) error {
	h := sha256.Sum256(nonce)
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if end, ok := m.used[h]; ok && now.Before(end) {
		return ErrUsed
	}
	if len(m.used) >= MaxNonces {
		for k, end := range m.used {
			if !now.Before(end) {
				delete(m.used, k)
			}
		}
		if len(m.used) >= MaxNonces {
			return errors.New("the store is full")
		}
	}
	m.used[h] = until
	return nil
}
