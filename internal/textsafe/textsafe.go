// Package textsafe cleans text for a terminal, a log or an AI agent (F32 and F33 of the security review of
// 0.11.0): text from other parties (a login of a failed login, a URL path, an audit event of another node) must not
// bring control characters (terminal escape sequences, new lines that look like other records) or the Unicode
// controls of the text direction.
package textsafe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean returns s with each control character, each control of the text direction and each byte that is not UTF-8
// as a visible escape (\x1b, \u202e). Other text stays the same.
func Clean(s string) string {
	if !needs(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x80 && unicode.IsControl(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsControl(r) || bidi(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// Has reports whether Clean changes s.
func Has(s string) bool { return needs(s) }

func needs(s string) bool {
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && n == 1) || unicode.IsControl(r) || bidi(r) {
			return true
		}
		i += n
	}
	return false
}

// bidi: the embeddings, overrides and isolates of the text direction (U+202A to U+202E, U+2066 to U+2069) and the
// marks U+200E, U+200F, U+061C.
func bidi(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}

// CleanLines returns s with each line cleaned (Clean): the new lines stay, all other control characters become
// visible escapes. For text of many lines from another party, for example the debug data of a device.
func CleanLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = Clean(l)
	}
	return strings.Join(lines, "\n")
}
