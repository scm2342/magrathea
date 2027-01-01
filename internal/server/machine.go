package server

// The machine identities (plan 79 §4.1, ADR-0105 item 1): a signed request whose key ID no device has is looked up in
// the view machine_identities. The caller gets the kind, the ID and the name; the middleware accepts a procedure only
// when it is in the allow-list of the kind, and refuses each other procedure (fail closed).

import (
	"context"
	"strings"

	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
)

// machineCaller is the machine identity of a signed request.
type machineCaller struct {
	kind     machine.Kind
	id, name string
	key      sign.PublicKey
	proposer *proposerCaller // the kind proposer: its object types
}

// machineKey is the context key of the machine identity of a request.
type machineKey struct{}

// machineProcedures are the allow-lists of the kinds. A kind without a list calls nothing.
var machineProcedures = map[machine.Kind]map[string]bool{
	machine.Proposer:   proposerProcedures,
	machine.Gatekeeper: gatekeeperProcedures,
}

// gatekeeperProcedures are the procedures that a gatekeeper can call (plan 79 §4.2; the service comes with the
// verdicts).
var gatekeeperProcedures = map[string]bool{}

// allowed reports whether the machine identity can call the procedure.
func (m *machineCaller) allowed(path string) bool { return machineProcedures[m.kind][path] }

// lookupMachine finds the active machine identity with the key ID (a signed request without a device). The error is
// sql.ErrNoRows when no active identity has the key.
func (s *Server) lookupMachine(ctx context.Context, id sign.KeyID) (*machineCaller, error) {
	m, err := machine.Lookup(ctx, s.cfg.State, id, s.cfg.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	c := &machineCaller{kind: m.Kind, id: m.ID, name: m.Name, key: m.Key}
	if m.Kind == machine.Proposer {
		var types string
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT types FROM proposers WHERE id = ?`, m.ID).Scan(&types); err != nil {
			return nil, err
		}
		c.proposer = &proposerCaller{id: m.ID, name: m.Name}
		if types != "" {
			c.proposer.types = strings.Split(types, ",")
		}
	}
	return c, nil
}
