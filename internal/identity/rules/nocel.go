//go:build nocel || mips || mipsle || mips64 || mips64le || (netbsd && arm64)

package rules

import (
	"errors"

	"github.com/scm2342/magrathea/internal/identity"
)

// Available reports whether this binary has CEL.
const Available = false

// ErrNoCEL: a build with the tag nocel has no CEL (question 208).
var ErrNoCEL = errors.New("this binary has no CEL (the build tag nocel): it can not check the identity rules")

// Compiled are the rules with the checked expressions (none in this build).
type Compiled struct{}

// Compile refuses the rules.
func Compile(*identity.Rules) (*Compiled, error) { return nil, ErrNoCEL }

// Evaluate denies: without CEL, no rule can be checked.
func (c *Compiled) Evaluate(string, map[string]any, User, int) Result {
	return Result{Denied: true, Errors: []string{ErrNoCEL.Error()}}
}
