package admin

// The tokens of the machine identities (plan 79 §4.1, ADR-0105 item 1): a proposer (MGP1:…) and a gatekeeper
// (MGK1:…). Both have an Ed25519 seed that the machine of the admin makes; the state has only the public key.

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
)

// NewMachineSeed makes the seed of a new machine identity (or of a new key) and its public key.
func NewMachineSeed() (seed, pub []byte, err error) {
	seed = make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	return seed, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

// EncodeGatekeeperToken is the text of a gatekeeper token.
func EncodeGatekeeperToken(t *apiv1.GatekeeperToken) (string, error) {
	return machine.EncodeToken(machine.Gatekeeper, t)
}

// ParseGatekeeperToken reads the text of a gatekeeper token.
func ParseGatekeeperToken(text string) (*apiv1.GatekeeperToken, error) {
	t := &apiv1.GatekeeperToken{}
	if err := machine.DecodeToken(machine.Gatekeeper, text, t); err != nil {
		return nil, fmt.Errorf("admin: %w", err)
	}
	if t.GetVersion() != 1 || len(t.GetSeed()) != ed25519.SeedSize || !ids.Valid(ids.Gatekeeper, t.GetGatekeeperId()) ||
		len(t.GetNetworkFingerprint()) != 32 || len(t.GetTargets()) == 0 {
		return nil, errors.New("admin: the gatekeeper token is not complete")
	}
	return t, nil
}

// ParseMachineToken reads the text of a token of each kind: an *apiv1.ProposerToken or an *apiv1.GatekeeperToken.
func ParseMachineToken(text string) (machine.Kind, proto.Message, error) {
	k, ok := machine.TokenKind(text)
	if !ok {
		return "", nil, errors.New("admin: not a token of a machine identity (MGP1:… or MGK1:…)")
	}
	var m proto.Message
	var err error
	switch k {
	case machine.Proposer:
		m, err = ParseProposerToken(text)
	case machine.Gatekeeper:
		m, err = ParseGatekeeperToken(text)
	}
	if err != nil {
		return "", nil, err
	}
	return k, m, nil
}
