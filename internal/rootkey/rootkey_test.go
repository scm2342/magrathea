package rootkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	data, err := Encrypt(priv, "correct horse battery", 10)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
		t.Fatalf("not an armored age file: %q", data[:40])
	}
	got, err := Decrypt(data, "correct horse battery")
	if err != nil || !got.Equal(priv) {
		t.Fatalf("Decrypt = %v", err)
	}
	if _, err := Decrypt(data, "wrong horse battery"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
}

func TestShortPassphraseRefused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Encrypt(priv, "short", 10); err == nil {
		t.Fatal("short passphrase accepted")
	}
}
