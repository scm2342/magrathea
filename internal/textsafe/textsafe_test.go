package textsafe

import "testing"

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"alice":                   "alice",
		"grüße, 世界":               "grüße, 世界",
		"\x1b[2J\x1b]0;owned\x07": `\x1b[2J\x1b]0;owned\x07`,
		"bob\napproved by alice":  `bob\x0aapproved by alice`,
		"a\tb\rc\x7f":             `a\x09b\x0dc\x7f`,
		"evil\u202etxt.exe":       `evil\u202etxt.exe`,
		"\u0085next":              `\u0085next`,
		"bad \xff utf8":           `bad \xff utf8`,
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
		if Has(in) != (in != want) {
			t.Errorf("Has(%q) = %v", in, Has(in))
		}
	}
}
