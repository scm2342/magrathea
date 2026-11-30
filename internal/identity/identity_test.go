package identity

import (
	"strings"
	"testing"
)

// TestParse: the line format of plan 32 §7.4 (without the line idp: PutIdp configures the IdPs).
func TestParse(t *testing.T) {
	r, err := Parse(`# comment
keep corp email: string, groups: list( string ), n: int
keep corp ok: bool
deny corp if '"blocked" in claims.groups'
grant corp if '"eng" in claims.groups' give group:developers
grant corp if '"ops" in claims.groups' give group:ops approve
grant corp give groups from 'claims.groups.filter(g, g.startsWith("vpn-"))'
enroll corp if 'claims.n > 3' mode auto-restricted
enroll lab mode approval
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Keep["corp"]) != 4 || r.Keep["corp"][1].Type != "list(string)" || len(r.Deny) != 1 || len(r.Grant) != 3 ||
		!r.Grant[1].Approve || r.Grant[2].From == "" || r.Grant[2].If != "" || len(r.Enroll) != 2 ||
		r.Enroll[0].Mode != "auto-restricted" || r.Enroll[1].Idp != "lab" || r.Deny[0].Line != 4 {
		t.Fatalf("%+v", r)
	}
	if got := strings.Join(r.Idps(), ","); got != "corp,lab" {
		t.Errorf("idps %s", got)
	}
	for _, c := range []struct{ text, want string }{
		{"keep corp email: map", "the type"},
		{"keep corp e-mail: string", "CEL identifier"},
		{"keep corp a: string, a: int", "two times"},
		{"keep Corp a: string", "DNS label"},
		{"deny corp", "deny <idp> if"},
		{"deny corp if 'x", "closing"},
		{"deny corp if x", "quoted expression"},
		{"grant corp give group:Ops", "DNS label"},
		{"grant corp give role:admin", "not in this release"},
		{"grant corp give groups from claims.groups", "single quotes"},
		{"grant corp 'x' give group:a", "wrong place"},
		{"enroll corp mode fast", "the mode"},
		{"enroll corp mode auto profile x", "not in this release"},
		{"enroll corp", "mode is necessary"},
		{"group oncall = 'true'", "not in this release"},
		{"allow corp", "unknown rule"},
	} {
		if _, err := Parse(c.text); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.text, err, c.want)
		}
	}
}
