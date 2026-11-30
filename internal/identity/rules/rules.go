// Package rules type-checks and evaluates the identity rules with CEL (release 0.21, plan 32 §7, ADR-0055,
// questions 208 and 209). Only the server nodes evaluate; the result goes into the state, the state machine does not
// run CEL. A build with the tag nocel has no CEL (Compile refuses the rules), and the builds without the server
// (MIPS) neither (question 208).
package rules

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/identity"
)

// Limits of the evaluation (question 209).
const (
	CostLimit    = 100_000
	MaxList      = 256 // values in a list claim
	MaxString    = 256 // bytes in a string claim
	MaxIdpGroups = 16  // the default of oidc.max_idp_groups
)

// User are the attributes of a user from Magrathea.
type User struct {
	Login, Kind string
}

// Result is the result of the rules for one user.
type Result struct {
	Denied    bool
	Groups    []string // the groups of the matching grant rules, sorted
	Approve   []string // of them: the groups with the mark approve
	IdpGroups []string // the values of give groups from, sorted and without duplicates
	Enroll    *identity.Enroll
	Errors    []string // "line N: …": each is a metric and an audit event for the caller
}

// Keep returns the declared claims of the IdP with their types, from the claims of an ID token. A claim with another
// type, or above the limits, is dropped (a warning).
func Keep(r *identity.Rules, idp string, claims map[string]any) (map[string]any, []string) {
	out := map[string]any{}
	var warn []string
	for _, c := range r.Keep[idp] {
		v, ok := claims[c.Name]
		if !ok {
			continue
		}
		got, err := convert(c.Type, v)
		if err != nil {
			warn = append(warn, fmt.Sprintf("the claim %s is dropped: %v", c.Name, err))
			continue
		}
		out[c.Name] = got
	}
	return out, warn
}

func convert(typ string, v any) (any, error) {
	switch typ {
	case "string":
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("not a string")
		}
		if len(s) > MaxString {
			return nil, fmt.Errorf("longer than %d bytes", MaxString)
		}
		return s, nil
	case "bool":
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("not a bool")
		}
		return b, nil
	case "int":
		switch n := v.(type) {
		case float64:
			if n != math.Trunc(n) || math.Abs(n) > 1<<53 {
				return nil, fmt.Errorf("not an integer")
			}
			return int64(n), nil
		case int64:
			return n, nil
		case int:
			return int64(n), nil
		}
		return nil, fmt.Errorf("not an int")
	case "list(string)":
		var list []string
		switch l := v.(type) {
		case []string:
			list = slices.Clone(l)
		case []any:
			for _, x := range l {
				s, ok := x.(string)
				if !ok {
					return nil, fmt.Errorf("not a list of strings")
				}
				list = append(list, s)
			}
		default:
			return nil, fmt.Errorf("not a list")
		}
		if len(list) > MaxList {
			return nil, fmt.Errorf("more than %d values", MaxList)
		}
		for _, s := range list {
			if len(s) > MaxString {
				return nil, fmt.Errorf("a value longer than %d bytes", MaxString)
			}
		}
		return list, nil
	}
	return nil, fmt.Errorf("the type %s", typ)
}

// sortUnique sorts a list and removes the duplicates (question 209: each list result is deterministic).
func sortUnique(l []string) []string {
	l = slices.Clone(l)
	slices.Sort(l)
	return slices.Compact(l)
}

// errLine is the error of a rule.
func errLine(line int, err error) string {
	return fmt.Sprintf("line %d: %s", line, strings.TrimSpace(strings.SplitN(err.Error(), "\n", 2)[0]))
}
