// Package agekey has the rules of the age recipients of the backups (ADR-0046, question 457) for the state machine,
// the server and the frontends: only the age module and the standard library (the CLI on MIPS has no SQLite).
package agekey

import (
	"strings"

	"filippo.io/age"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// PostQuantum reports whether r is a post-quantum age recipient (age1pq1…, `age-keygen -pq`).
func PostQuantum(r string) bool {
	_, err := age.ParseHybridRecipient(r)
	return err == nil
}

// Classic returns the recipients that are not post-quantum (X25519, age1…): a backup to them can be decrypted later
// by a quantum computer ("store now, decrypt later").
func Classic(rs []string) []string {
	var out []string
	for _, r := range rs {
		if !PostQuantum(r) {
			out = append(out, r)
		}
	}
	return out
}

// ClassicWarning is the warning for recipients that are not post-quantum; empty when all are post-quantum.
func ClassicWarning(rs []string) string {
	if len(Classic(rs)) == 0 {
		return ""
	}
	return "The backup recipients are X25519 keys (age1…), not post-quantum: a copy of a backup can be decrypted later " +
		"by a quantum computer. Make new keys with age-keygen -pq and set them (magrathea admin backup recipients)."
}

// Short is a recipient for a message: a post-quantum recipient has about 2000 characters. The text can be a recipient
// that is not valid: Short cuts by runes and cleans it (S-329).
func Short(r string) string {
	rs := []rune(r)
	if len(rs) > 40 {
		rs = append(append(rs[:20:20], '…'), rs[len(rs)-12:]...)
	}
	return textsafe.Clean(string(rs))
}

// Parse parses a recipient of either kind (a post-quantum one, or an X25519 one of a network that has not replaced
// its recipients yet). age refuses to mix the two kinds in one file.
func Parse(r string) (age.Recipient, error) {
	if strings.HasPrefix(r, "age1pq1") {
		return age.ParseHybridRecipient(r)
	}
	return age.ParseX25519Recipient(r) //nolint:staticcheck // the recipients of a network before question 457
}
