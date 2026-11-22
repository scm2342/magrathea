// Package rootkey stores the offline root key (plans/16, question 5): an Ed25519 key, encrypted with a
// passphrase in the age format (scrypt). The file can also be decrypted with the age tool in an emergency.
package rootkey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const pemType = "MAGRATHEA OFFLINE ROOT KEY"

// MinPassphraseLength is the minimum length of the passphrase.
const MinPassphraseLength = 12

// Encrypt returns the age-encrypted, ASCII-armored root key. workFactor is the scrypt work factor (log2 N);
// 0 means the age default (18).
func Encrypt(priv ed25519.PrivateKey, passphrase string, workFactor int) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("rootkey: invalid key")
	}
	if len(passphrase) < MinPassphraseLength {
		return nil, fmt.Errorf("rootkey: the passphrase needs at least %d characters", MinPassphraseLength)
	}
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
	}
	if workFactor > 0 {
		r.SetWorkFactor(workFactor)
	}
	var out bytes.Buffer
	aw := armor.NewWriter(&out)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(w, &pem.Block{Type: pemType, Bytes: priv.Seed()}); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Decrypt returns the root key from data that Encrypt made.
func Decrypt(data []byte, passphrase string) (ed25519.PrivateKey, error) {
	id, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), id)
	if err != nil {
		return nil, fmt.Errorf("rootkey: decrypt: %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(plain)
	if block == nil || block.Type != pemType || len(block.Bytes) != ed25519.SeedSize {
		return nil, errors.New("rootkey: not a Magrathea root key")
	}
	return ed25519.NewKeyFromSeed(block.Bytes), nil
}
