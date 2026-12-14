package backup

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// TestEncryptText (plan 47 §7.4): the challenge of a backup key is armored and decrypts with the key of the recipient
// (as age -d).
func TestEncryptText(t *testing.T) {
	key, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	ct, err := EncryptText([]byte("ABCD2345\n"), key.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(ct), "-----BEGIN AGE ENCRYPTED FILE-----") {
		t.Fatalf("not armored: %s", ct)
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(ct)), key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	if string(b) != "ABCD2345\n" {
		t.Fatalf("decrypted %q", b)
	}
	if _, err := EncryptText([]byte("x"), "ssh-ed25519 AAAA"); err == nil {
		t.Error("an ssh recipient")
	}
}
