// Package machine is the base of the machine identities (ADR-0105 item 1, plan 79 §4.1): a service identity of one
// network with its own Ed25519 key, a name, an expiry and a revocation. It is not a user: no role, no session, no
// device. Two kinds share the base: the proposer (plan 43 §6) and the gatekeeper (plan 79). The package has the common
// parts: the kinds, the text of a token, the key ID, the checks of a new key, and the lookup of the key of a signed
// request in the view machine_identities. Each kind keeps its own table, its allow-list of procedures and its rules in
// the state machine.
package machine

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/scm2342/magrathea/internal/sign"
)

// Kind is the kind of a machine identity (the column machine_identities.kind).
type Kind string

// The kinds.
const (
	Proposer   Kind = "proposer"
	Gatekeeper Kind = "gatekeeper"
)

// Kinds are all kinds, in the order of the token prefixes.
var Kinds = []Kind{Proposer, Gatekeeper}

const (
	// MaxLife is the longest expiry of a machine identity after its creation or the change of its expiry.
	MaxLife = 365 * 24 * time.Hour
	// MaxProposers and MaxGatekeepers limit the identities of a network that are not revoked.
	MaxProposers   = 32
	MaxGatekeepers = 8
)

// Prefix is the prefix of the text of a token of the kind: MGP1: or MGK1:.
func (k Kind) Prefix() string {
	switch k {
	case Proposer:
		return "MGP1:"
	case Gatekeeper:
		return "MGK1:"
	}
	return ""
}

// EncodeToken is the text of a token of the kind: the prefix and the base64url of the message.
func EncodeToken(k Kind, m proto.Message) (string, error) {
	if k.Prefix() == "" {
		return "", fmt.Errorf("machine: kind %q", k)
	}
	b, err := proto.Marshal(m)
	if err != nil {
		return "", err
	}
	return k.Prefix() + base64.RawURLEncoding.EncodeToString(b), nil
}

// TokenKind is the kind of the text of a token from its prefix; ok is false for another text.
func TokenKind(text string) (Kind, bool) {
	text = strings.TrimSpace(text)
	for _, k := range Kinds {
		if strings.HasPrefix(text, k.Prefix()) {
			return k, true
		}
	}
	return "", false
}

// DecodeToken reads the text of a token of the kind into m. The caller checks the fields of m.
func DecodeToken(k Kind, text string, m proto.Message) error {
	rest, ok := strings.CutPrefix(strings.TrimSpace(text), k.Prefix())
	if !ok || k.Prefix() == "" {
		return fmt.Errorf("not a %s token (%s…)", k, k.Prefix())
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return fmt.Errorf("the %s token: %w", k, err)
	}
	if err := proto.Unmarshal(b, m); err != nil {
		return fmt.Errorf("the %s token: %w", k, err)
	}
	return nil
}

// KeyID is the key ID of the public key of a machine identity (the column key_id; the lookup of a signed request).
func KeyID(pub []byte) string { return sign.DeviceKey(pub).ID().String() }

// Invalid is the refusal of a check: the state machine makes it a rejection of the operation.
type Invalid struct{ Reason string }

func (e *Invalid) Error() string { return e.Reason }

func invalid(format string, args ...any) error { return &Invalid{Reason: fmt.Sprintf(format, args...)} }

// label is the rule for a name: a DNS label (plans/15).
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CheckName checks the name of a new machine identity: a DNS label.
func CheckName(name string) error {
	if !label.MatchString(name) {
		return invalid("the name %q is not a DNS label", name)
	}
	return nil
}

// CheckKey checks the public key of a new machine identity: Ed25519 (32 bytes).
func CheckKey(pub []byte) error {
	if len(pub) != 32 {
		return invalid("the public key is not an Ed25519 key (32 bytes)")
	}
	return nil
}

// CheckExpiry checks an expiry: after now and at most MaxLife later.
func CheckExpiry(expiresMs, nowMs int64) error {
	if expiresMs <= nowMs || expiresMs > nowMs+MaxLife.Milliseconds() {
		return invalid("the expiry must be after now and at most %s later", MaxLife)
	}
	return nil
}

// Querier is the part of *sql.DB and *sql.Tx that the checks need.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// CheckUnused checks that no device and no machine identity (of each kind, also a revoked one) has the key, and that
// no machine identity has the ID (G-17: a key is never the key of a device or of another machine identity).
func CheckUnused(ctx context.Context, q Querier, pub []byte, id string) error {
	kid := sign.DeviceKey(pub).ID()
	var n int
	if err := q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM devices WHERE signing_key_id = ?) +
		(SELECT count(*) FROM machine_identities WHERE key_id = ? OR id = ?)`, kid[:], kid.String(), id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return invalid("the key or the ID is in use")
	}
	return nil
}

// Identity is an active machine identity (not revoked, not expired).
type Identity struct {
	Kind      Kind
	ID, Name  string
	NetworkID string
	Key       sign.PublicKey
}

// Lookup finds the active machine identity with the key ID at now (a signed request without a device). The error is
// sql.ErrNoRows when no active identity has the key.
func Lookup(ctx context.Context, q Querier, id sign.KeyID, nowMs int64) (*Identity, error) {
	var pub []byte
	var kind string
	m := &Identity{}
	err := q.QueryRowContext(ctx, `SELECT kind, id, name, network_id, public_key FROM machine_identities
		WHERE key_id = ? AND revoked_ms IS NULL AND expires_ms > ?`, id.String(), nowMs).
		Scan(&kind, &m.ID, &m.Name, &m.NetworkID, &pub)
	if err != nil {
		return nil, err
	}
	m.Kind = Kind(kind)
	if m.Kind.Prefix() == "" {
		return nil, errors.New("machine: unknown kind " + kind)
	}
	m.Key = sign.DeviceKey(pub)
	return m, nil
}
