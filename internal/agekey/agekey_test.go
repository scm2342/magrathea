package agekey

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

// TestParse (question 457): both kinds of recipients encrypt (a network from before has X25519 recipients); only the
// post-quantum kind counts as post-quantum; the warning names only X25519 recipients; Short makes a long key short.
func TestParse(t *testing.T) {
	pq, _ := age.GenerateHybridIdentity()
	classic, _ := age.GenerateX25519Identity() //nolint:staticcheck // the kind of a network from before
	for _, c := range []struct {
		id        age.Identity
		recipient string
		pq        bool
	}{{pq, pq.Recipient().String(), true}, {classic, classic.Recipient().String(), false}} {
		r, err := Parse(c.recipient)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		w, _ := age.Encrypt(&buf, r)
		_, _ = w.Write([]byte("secret"))
		_ = w.Close()
		out, err := age.Decrypt(&buf, c.id)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(out); string(b) != "secret" || PostQuantum(c.recipient) != c.pq {
			t.Errorf("%s: %q, post-quantum %v", Short(c.recipient), b, PostQuantum(c.recipient))
		}
	}
	if _, err := Parse("ssh-ed25519 AAAA"); err == nil {
		t.Error("an SSH key")
	}
	if w := ClassicWarning([]string{pq.Recipient().String()}); w != "" {
		t.Errorf("a warning for post-quantum recipients: %s", w)
	}
	if w := ClassicWarning([]string{pq.Recipient().String(), classic.Recipient().String()}); !strings.Contains(w, "age-keygen -pq") {
		t.Errorf("the warning: %q", w)
	}
	if s := Short(pq.Recipient().String()); len(s) > 40 || !strings.HasPrefix(s, "age1pq1") {
		t.Errorf("short: %q", s)
	}
}
