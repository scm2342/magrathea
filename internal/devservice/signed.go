package devservice

// The signed identity of the caller for a TCP backend on the loopback address (plan 71, ADR-0101): the form of the
// backend, the signing key of a service identity, and the limit of the calls that only the statement needs.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/generation"
)

// SignedPrefix is the prefix of a TCP backend that gets the signed identity of the caller: signed:127.0.0.1:8080.
const SignedPrefix = "signed:"

// IsSigned reports whether a backend gets the signed identity of the caller.
func IsSigned(backend string) bool { return strings.HasPrefix(backend, SignedPrefix) }

// GetsIdentity reports whether a backend gets the identity of the caller (a unix socket, or signed): only the
// frontends of the host set it, and a pre-approval is not sufficient (plan 64 §4, plan 71 §5).
func GetsIdentity(backend string) bool { return IsUnix(backend) || IsSigned(backend) }

// Address is the address of a TCP backend without the prefix signed:.
func Address(backend string) string { return strings.TrimPrefix(backend, SignedPrefix) }

// HasSigned reports whether a port of the service has a signed backend.
func (b Backends) HasSigned(s *apiv1.ServiceConfig) bool {
	for _, p := range s.GetPorts() {
		if IsSigned(b[s.GetName()][p]) {
			return true
		}
	}
	return false
}

// signedPossible is ServiceConfig.signed_state when the server node gives a statement.
const signedPossible = "possible"

// SignedPossible reports whether the server node gives a statement for the service: the gate is enabled, and the
// service has the option identity or the audience own.
func SignedPossible(s *apiv1.ServiceConfig) bool {
	return s.GetSignedState() == signedPossible && SignedName(s) != ""
}

// SignedName is the field service of the signed identity: identity_name (plan 74 step b). The bundle field
// signed_service is only for the agents of release 0.58 and older; the server nodes still write it (its removal:
// IDEA-0072). Empty: the bundle has no identity_name (before the gate check/fixes-0.58), so no signed identity.
func SignedName(s *apiv1.ServiceConfig) string {
	if s.GetSignedState() == "" {
		return ""
	}
	return s.GetIdentityName()
}

// SignedPortState is the state of a port with a signed backend (valid: the statement is valid).
func SignedPortState(s *apiv1.ServiceConfig, valid bool) string {
	switch {
	case s.GetSignedState() == "":
		return "waits: gate"
	case !SignedPossible(s):
		return "waits: identity off"
	case !valid:
		return "waits: statement"
	}
	return StateReady
}

func (k *Keys) signName(id string) string {
	if k.Store != nil {
		return id + SignExt + SealedExt
	}
	return id + SignExt
}

// Signing returns the signing key of an identity (fs.ErrNotExist: none).
func (k *Keys) Signing(id string) (ed25519.PrivateKey, error) {
	var b []byte
	var err error
	if k.Store != nil {
		b, err = k.Store.Read(k.signName(id))
	} else {
		b, err = os.ReadFile(filepath.Join(k.Dir, k.signName(id)))
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("the signing key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the signing key is not Ed25519")
	}
	return key, nil
}

// signingPublic returns the public signing key of an identity; without a key, it makes one.
func (k *Keys) signingPublic(id string) (ed25519.PublicKey, error) {
	key, err := k.Signing(id)
	if err == nil {
		return key.Public().(ed25519.PublicKey), nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if k.Store != nil {
		err = k.Store.WriteMode(k.signName(id), b, 0o640)
	} else {
		err = generation.WriteFileAtomic(filepath.Join(k.Dir, k.signName(id)), b, 0o640)
	}
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// signingKey returns the signing key that the state should have for the service: the key of the host when a port has a
// signed backend and the server node permits it; the recorded key when nothing should change; nil: no key.
func signingKey(o StepOptions, s *apiv1.ServiceConfig) ([]byte, error) {
	switch {
	case o.HasSigned == nil: // the backends do not read
		return recordedSigning(o, s), nil
	case !o.HasSigned(s):
		return nil, nil
	case SignedPossible(s):
		return o.Keys.signingPublic(s.GetIdentityId())
	}
	return recordedSigning(o, s), nil // the identity is off now: the key stays as it is
}

// recordedSigning is the recorded signing key when it is the one of this host, else nil.
func recordedSigning(o StepOptions, s *apiv1.ServiceConfig) []byte {
	key, err := o.Keys.Signing(s.GetIdentityId())
	if err != nil || !key.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(s.GetSigningPubkey())) {
		return nil
	}
	return s.GetSigningPubkey()
}

// The limits of the early calls (plan 71 §4). The host and its services share one budget on the server node (10 calls,
// one more each 6 minutes): the early calls of all services together use at most the half of it.
const (
	earlyBurst    = 4
	earlyRefill   = 12 * time.Minute
	earlyRetry    = 10 * time.Minute
	earlyMaxRetry = 2 * time.Hour
	// No server node can serve the call (for example, it starts again after a rotation of its keys): the next try is
	// soon, with a double delay up to earlyRetry.
	earlySoon = 15 * time.Second
)

// Early limits the calls of the step that only the signed identity needs: the record of a signing key for a Nebula key
// that is recorded, and a renewal only for the statement. One for the host, not for each service: at once when the
// input changed (the state of a service, a recorded key, a new manifest), then after 10 minutes with a double delay up
// to 2 hours; and never more than the half of the budget of the host. When no server node can serve the call, the next
// one comes after 15 seconds with a double delay up to 10 minutes; a call without an answer does not count.
type Early struct {
	mark   string
	next   time.Time
	delay  time.Duration
	soon   time.Duration // the delay after a call that no server node could serve (0: the last call had an answer)
	tokens float64
	last   time.Time
}

// earlyMark is the input of the early calls: a change permits a call at once.
func earlyMark(o StepOptions) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d", o.Manifest)
	for _, s := range o.Bundle.GetServices() {
		fmt.Fprintf(&b, "|%s %s %s %s %v", s.GetIdentityId(), s.GetSignedState(), SignedName(s),
			hex.EncodeToString(s.GetSigningPubkey()), o.HasSigned != nil && o.HasSigned(s))
	}
	return b.String()
}

// earlyStep is the use of Early in one step.
type earlyStep struct {
	e             *Early
	off           bool
	used, failure bool
	unavailable   bool
}

// Next is the time of the next early call after one that no server node could serve (zero: none waits). The long-poll
// of the host ends in time for it.
func (e *Early) Next() time.Time {
	if e.soon == 0 {
		return time.Time{}
	}
	return e.next
}

func (e *Early) begin(mark string, now time.Time, off bool) *earlyStep {
	if e == nil {
		return &earlyStep{off: true}
	}
	if e.last.IsZero() {
		e.tokens, e.last = earlyBurst, now
	}
	if d := now.Sub(e.last); d > 0 {
		e.tokens = min(earlyBurst, e.tokens+float64(d)/float64(earlyRefill))
	}
	e.last = now
	if mark != e.mark {
		e.mark, e.next, e.delay, e.soon = mark, now, earlyRetry, 0
	}
	return &earlyStep{e: e, off: off || now.Before(e.next)}
}

// allow reports whether the step can make one more early call; it counts the call.
func (s *earlyStep) allow() bool {
	if s.off || s.failure || s.e.tokens < 1 {
		return false
	}
	s.e.tokens--
	s.used = true
	return true
}

// failed ends the early calls of this step: the next one after the delay. err is the error of the call (nil: it had an
// answer of no use).
func (s *earlyStep) failed(err error) {
	s.failure = true
	if err == nil || connect.CodeOf(err) != connect.CodeUnavailable {
		return
	}
	s.unavailable = true
	if !connect.IsWireError(err) { // no connection: the call did not use the budget of the host on a server node
		s.e.tokens++
	}
}

func (s *earlyStep) end(now time.Time) {
	if !s.used {
		return
	}
	if s.unavailable {
		s.e.soon = min(max(2*s.e.soon, earlySoon), earlyRetry)
		s.e.next = now.Add(s.e.soon)
		return
	}
	s.e.soon = 0
	s.e.next = now.Add(s.e.delay)
	if s.failure {
		s.e.delay = min(2*s.e.delay, earlyMaxRetry)
	} else {
		s.e.delay = earlyRetry
	}
}
