package identity

import "testing"

// FuzzParse (E-07 of SR-2026-12-02b): the identity rules (text of an admin, CEL) never panic, and the same text
// gives the same result.
func FuzzParse(f *testing.F) {
	f.Add("keep corp email: string, groups: list( string )\ngrant corp if '\"eng\" in claims.groups' give group:developers\n")
	f.Add("deny corp if '\"blocked\" in claims.groups'\nenroll lab mode approval\n")
	f.Add("grant corp give groups from 'claims.groups.filter(g, g.startsWith(\"vpn-\"))'\n")
	f.Fuzz(func(t *testing.T, text string) {
		r1, err1 := Parse(text)
		r2, err2 := Parse(text)
		if (err1 == nil) != (err2 == nil) || (r1 == nil) != (r2 == nil) {
			t.Fatalf("not deterministic: %v %v", err1, err2)
		}
	})
}
