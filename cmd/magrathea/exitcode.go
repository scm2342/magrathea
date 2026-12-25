package main

import (
	"errors"

	"connectrpc.com/connect"
	"github.com/scm2342/magrathea/internal/errtext"
)

// The exit codes of all commands (plan 67 B24, question 577). doc/frontends.md has the same table (TestExitCodeDoc).
const (
	codeOK          = 0 // done
	codeError       = 1 // an error
	codeUsage       = 2 // a wrong use of the command
	codeWaits       = 3 // a proposal that waits for approvals
	codeRefused     = 4 // refused: a guard, the approvers, no login or a missing right
	codeUnreachable = 5 // no server node reachable
)

// exitCodes is the table of the exit codes, in the order of doc/frontends.md.
var exitCodes = []struct {
	code    int
	meaning string
}{
	{codeOK, "done"},
	{codeError, "an error"},
	{codeUsage, "a wrong use of the command"},
	{codeWaits, "a proposal that waits for approvals"},
	{codeRefused, "refused: a guard, the approvers, no login or a missing right"},
	{codeUnreachable, "no server node reachable"},
}

// exitCode is the only map from an error to the exit code: nil is 0; a refusal of the server before a change set (no
// right, no login, no step-up: PermissionDenied, Unauthenticated) is 4 (a guard of the network gives 4 through
// takeResult); no answer of a server node (errtext.NoServerAnswer) is 5; all other errors are 1. A change set that
// the state machine refuses (its roles, the step-up for its risk, an approval requirement) comes as
// FailedPrecondition, the same code as a conflict: it is 1 (S-537). An error of the agent of this device is 1: the
// server nodes can be reachable.
func exitCode(err error) int {
	if err == nil {
		return codeOK
	}
	if errors.Is(err, errtext.ErrAgent) {
		return codeError
	}
	var se socketError
	if errors.As(err, &se) {
		return codeError
	}
	switch connect.CodeOf(err) {
	case connect.CodePermissionDenied, connect.CodeUnauthenticated:
		return codeRefused
	}
	if errtext.NoServerAnswer(err) {
		return codeUnreachable
	}
	return codeError
}
