// Package identity is the line format of the identity rules (release 0.21, plan 32 §7.4, ADR-0055): which claims of
// an IdP Magrathea keeps, who is denied, which groups a user gets, and the mode and the profile of a new device.
// The expressions are CEL; this package only parses the lines (the state machine uses it, without CEL). The package
// identity/rules type-checks and evaluates the expressions (only on the server nodes).
package identity

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Limits of the rules.
const (
	MaxText   = 64 << 10
	MaxRules  = 500
	MaxExpr   = 1024
	MaxClaims = 32 // for each IdP
)

// The types of a kept claim (question 209): no map and no dyn.
var ClaimTypes = []string{"string", "bool", "int", "list(string)"}

// The modes of an enroll rule (plan 03).
var Modes = []string{"auto", "auto-restricted", "approval", "holding"}

// Claim is a declared claim of an IdP.
type Claim struct {
	Name, Type string
}

// Rule is the common part of a rule: the line, the IdP and the condition (empty: always).
type Rule struct {
	Line int
	Idp  string
	If   string
}

// Grant gives a group (Group, with Approve: the first membership is a proposal), or the IdP-managed groups from a
// list expression (From).
type Grant struct {
	Rule
	Group   string
	Approve bool
	From    string
}

// Enroll gives the mode and the profile of a new device.
type Enroll struct {
	Rule
	Mode, Profile string
}

// Rules are the parsed rules.
type Rules struct {
	Keep   map[string][]Claim // by IdP, in the order of the text
	Deny   []Rule
	Grant  []Grant
	Enroll []Enroll // the first match counts
}

var (
	nameRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	claimRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// Parse parses the text of the rules. The errors name the line.
func Parse(text string) (*Rules, error) {
	if len(text) > MaxText {
		return nil, fmt.Errorf("identity rules: longer than %d bytes", MaxText)
	}
	r := &Rules{Keep: map[string][]Claim{}}
	n := 0
	for i, raw := range strings.Split(text, "\n") {
		line := i + 1
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if n++; n > MaxRules {
			return nil, fmt.Errorf("line %d: more than %d rules", line, MaxRules)
		}
		if err := r.line(line, s); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
	}
	return r, nil
}

// tokens splits a line into words and quoted expressions ('…'; an expression has no single quote: use "…" in CEL).
func tokens(s string) ([]string, []bool, error) {
	var words []string
	var quoted []bool
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		if s[0] == '\'' {
			end := strings.IndexByte(s[1:], '\'')
			if end < 0 {
				return nil, nil, fmt.Errorf("an expression without its closing '")
			}
			e := s[1 : end+1]
			if strings.TrimSpace(e) == "" || len(e) > MaxExpr {
				return nil, nil, fmt.Errorf("an expression is empty or longer than %d bytes", MaxExpr)
			}
			words, quoted = append(words, e), append(quoted, true)
			s = s[end+2:]
			continue
		}
		end := strings.IndexAny(s, " \t'")
		if end < 0 {
			end = len(s)
		}
		words, quoted = append(words, s[:end]), append(quoted, false)
		s = s[end:]
	}
	return words, quoted, nil
}

func (r *Rules) line(line int, s string) error {
	// keep <idp> <claim>: <type>, …  (the types have no spaces and no quotes)
	if rest, ok := strings.CutPrefix(s, "keep "); ok {
		idp, list, _ := strings.Cut(strings.TrimSpace(rest), " ")
		if !nameRE.MatchString(idp) {
			return fmt.Errorf("keep: the IdP %q is not a DNS label", idp)
		}
		for _, item := range strings.Split(list, ",") {
			name, typ, ok := strings.Cut(item, ":")
			name, typ = strings.TrimSpace(name), strings.ReplaceAll(strings.TrimSpace(typ), " ", "")
			switch {
			case !ok || !claimRE.MatchString(name):
				return fmt.Errorf("keep: %q is not <claim>: <type> (a claim is a CEL identifier)", strings.TrimSpace(item))
			case !slices.Contains(ClaimTypes, typ):
				return fmt.Errorf("keep: the type %q of %s: %s", typ, name, strings.Join(ClaimTypes, ", "))
			case slices.ContainsFunc(r.Keep[idp], func(c Claim) bool { return c.Name == name }):
				return fmt.Errorf("keep: the claim %s of %s two times", name, idp)
			}
			r.Keep[idp] = append(r.Keep[idp], Claim{Name: name, Type: typ})
		}
		if len(r.Keep[idp]) > MaxClaims {
			return fmt.Errorf("keep: more than %d claims for %s", MaxClaims, idp)
		}
		return nil
	}
	if strings.HasPrefix(s, "group ") {
		return fmt.Errorf("dynamic groups are not in this release (plan 32 §7.4)")
	}
	w, q, err := tokens(s)
	if err != nil {
		return err
	}
	if len(w) < 2 || q[0] || q[1] || !nameRE.MatchString(w[1]) {
		return fmt.Errorf("a rule is <kind> <idp> …, with the IdP as a DNS label")
	}
	rule := Rule{Line: line, Idp: w[1]}
	rest, rq := w[2:], q[2:]
	if len(rest) >= 2 && rest[0] == "if" && !rq[0] && rq[1] {
		rule.If, rest, rq = rest[1], rest[2:], rq[2:]
	} else if len(rest) >= 1 && rest[0] == "if" {
		return fmt.Errorf("if needs a quoted expression: if '<CEL>'")
	}
	fromList := w[0] == "grant" && len(rest) == 4 && rest[0] == "give" && rest[1] == "groups" && rest[2] == "from" &&
		!rq[0] && !rq[1] && !rq[2] && rq[3]
	for i, x := range rest {
		if rq[i] && !(fromList && i == 3) {
			return fmt.Errorf("an expression at a wrong place: '%s'", x)
		}
	}
	switch w[0] {
	case "deny":
		if rule.If == "" || len(rest) != 0 {
			return fmt.Errorf("deny <idp> if '<CEL>'")
		}
		r.Deny = append(r.Deny, rule)
	case "grant":
		g := Grant{Rule: rule}
		switch {
		case fromList:
			g.From = rest[3]
		case len(rest) >= 3 && rest[0] == "give" && rest[1] == "groups":
			return fmt.Errorf("grant: give groups from '<CEL>' (the expression in single quotes)")
		case len(rest) >= 2 && rest[0] == "give" && strings.HasPrefix(rest[1], "role:"):
			return fmt.Errorf("grant: roles from claims are not in this release (plan 32 §7.4)")
		case len(rest) >= 2 && rest[0] == "give" && strings.HasPrefix(rest[1], "group:"):
			g.Group = strings.TrimPrefix(rest[1], "group:")
			if !nameRE.MatchString(g.Group) {
				return fmt.Errorf("grant: the group %q is not a DNS label", g.Group)
			}
			switch {
			case len(rest) == 3 && rest[2] == "approve":
				g.Approve = true
			case len(rest) != 2:
				return fmt.Errorf("grant <idp> [if '<CEL>'] give group:<name> [approve]")
			}
		default:
			return fmt.Errorf("grant <idp> [if '<CEL>'] give group:<name> [approve], or give groups from '<CEL>'")
		}
		r.Grant = append(r.Grant, g)
	case "enroll":
		e := Enroll{Rule: rule}
		for len(rest) > 0 {
			if len(rest) < 2 {
				return fmt.Errorf("enroll <idp> [if '<CEL>'] mode <mode> [profile <name>]")
			}
			switch rest[0] {
			case "mode":
				if !slices.Contains(Modes, rest[1]) || e.Mode != "" {
					return fmt.Errorf("enroll: the mode %q: %s", rest[1], strings.Join(Modes, ", "))
				}
				e.Mode = rest[1]
			case "profile":
				// The device belongs to the user; the profile gives its settings and groups (question 195).
				if !nameRE.MatchString(rest[1]) || e.Profile != "" {
					return fmt.Errorf("enroll: the profile %q is not a DNS label", rest[1])
				}
				e.Profile = rest[1]
			default:
				return fmt.Errorf("enroll: %q: mode or profile", rest[0])
			}
			rest = rest[2:]
		}
		if e.Mode == "" {
			return fmt.Errorf("enroll: the mode is necessary")
		}
		r.Enroll = append(r.Enroll, e)
	default:
		return fmt.Errorf("unknown rule %q: keep, deny, grant or enroll", w[0])
	}
	return nil
}

// Idps returns the IdPs that the rules name, sorted.
func (r *Rules) Idps() []string {
	set := map[string]bool{}
	for idp := range r.Keep {
		set[idp] = true
	}
	for _, x := range r.Deny {
		set[x.Idp] = true
	}
	for _, x := range r.Grant {
		set[x.Idp] = true
	}
	for _, x := range r.Enroll {
		set[x.Idp] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
