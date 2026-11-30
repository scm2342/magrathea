//go:build !nocel && !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/identity"
)

const example = `# the example of plan 32 §7.4
keep corp email: string, groups: list(string), department: string, amr: list(string)
deny corp if '"blocked" in claims.groups'
grant corp if '"eng" in claims.groups'                          give group:developers
grant corp if '"ops" in claims.groups && "mfa" in claims.amr'   give group:ops approve
grant corp if 'claims.email.endsWith("@contractors.acme.org")'  give group:contractors
grant corp give groups from 'claims.groups.filter(g, g.startsWith("vpn-"))'
enroll corp if 'claims.department == "finance"'  mode auto-restricted profile office
enroll corp if '"eng" in claims.groups'          mode auto
enroll corp                                      mode approval
`

func compiled(t *testing.T, text string) *Compiled {
	t.Helper()
	r, err := identity.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRules (plan 32 §7.4, question 209): the example; deny wins and an error in it denies; a grant gives the
// union, sorted; groups from a claim are sorted and without duplicates; the first enroll rule; a missing claim
// never opens access; the types of the kept claims; the limit of the IdP groups.
func TestRules(t *testing.T) {
	r, err := identity.Parse(example)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	claims, warn := Keep(r, "corp", map[string]any{"email": "a@acme.org", "department": "finance",
		"groups": []any{"vpn-b", "eng", "ops", "vpn-a", "vpn-b"}, "amr": []any{"mfa"}, "other": "dropped", "age": 3})
	if len(warn) != 0 || len(claims) != 4 {
		t.Fatalf("kept %v, warnings %v", claims, warn)
	}
	res := c.Evaluate("corp", claims, User{Login: "a", Kind: "oidc"}, 0)
	if res.Denied || strings.Join(res.Groups, ",") != "developers,ops" || strings.Join(res.Approve, ",") != "ops" ||
		strings.Join(res.IdpGroups, ",") != "vpn-a,vpn-b" || res.Enroll == nil || res.Enroll.Profile != "office" ||
		res.Enroll.Mode != "auto-restricted" || len(res.Errors) != 0 {
		t.Errorf("result %+v", res)
	}
	// Without the claim groups: the deny rule has an error and denies; the grants on groups do not match.
	claims, _ = Keep(r, "corp", map[string]any{"email": "x@contractors.acme.org", "department": "it"})
	res = c.Evaluate("corp", claims, User{}, 0)
	if !res.Denied || len(res.Errors) < 2 || strings.Join(res.Groups, ",") != "contractors" {
		t.Errorf("a missing claim: %+v", res)
	}
	// A wrong type is dropped, with a warning.
	if _, warn := Keep(r, "corp", map[string]any{"groups": "eng", "email": 3.0}); len(warn) != 2 {
		t.Errorf("warnings %v", warn)
	}
	// The limit of the groups from the IdP.
	var many []any
	for i := range 20 {
		many = append(many, "vpn-"+string(rune('a'+i)))
	}
	claims, _ = Keep(r, "corp", map[string]any{"groups": many, "amr": []any{}, "email": "", "department": ""})
	if res := c.Evaluate("corp", claims, User{}, 16); res.IdpGroups != nil || !slices.ContainsFunc(res.Errors,
		func(e string) bool { return strings.Contains(e, "more than 16") }) {
		t.Errorf("the limit: %+v", res)
	}
	// Another IdP: no rule matches, no enroll.
	if res := c.Evaluate("other", nil, User{}, 0); res.Denied || res.Enroll != nil || len(res.Groups) != 0 {
		t.Errorf("another IdP: %+v", res)
	}
}

// TestCompileErrors: the type check refuses wrong expressions before the change set (plan 32 §7.3).
func TestCompileErrors(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"keep corp department: string\ndeny corp if 'claims.department == 1'", "line 2"},
		{"deny corp if 'claims.unknown == \"x\"'", "undeclared"},
		{"keep corp email: string\ndeny corp if 'claims.email'", "not bool"},
		{"keep corp groups: list(string)\ngrant corp give groups from 'claims.groups.size()'", "not list(string)"},
	} {
		r, err := identity.Parse(c.text)
		if err != nil {
			t.Fatalf("%q: %v", c.text, err)
		}
		if _, err := Compile(r); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.text, err, c.want)
		}
	}
}

// TestCostLimit: an expensive rule stops at the limit (an error: it does not match).
func TestCostLimit(t *testing.T) {
	c := compiled(t, "keep corp groups: list(string)\n"+
		"grant corp if 'claims.groups.all(a, claims.groups.all(b, claims.groups.all(x, a + b + x != \"\")))' give group:x")
	var g []any
	for i := range 256 {
		g = append(g, strings.Repeat("g", i%7+1))
	}
	res := c.Evaluate("corp", map[string]any{"groups": toStrings(g)}, User{}, 0)
	if len(res.Groups) != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "cost") {
		t.Errorf("result %+v", res)
	}
}

func toStrings(l []any) []string {
	var out []string
	for _, x := range l {
		out = append(out, x.(string))
	}
	return out
}
