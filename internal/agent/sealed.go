package agent

// The keys of a Linux device, encrypted with wrapping keys in systemd credentials (ADR-0062, plan 38 §2.2): root makes
// two wrapping keys one time (agent-key, nebula-key; `magrathea agent -make-wrapping-keys`), the units load them
// (LoadCredentialEncrypted), and the agent encrypts the keys itself (internal/keystore): signing.key.enc with
// agent-key, nebula.key.enc with nebula-key. magrathea nebula has only nebula-key: it can not open the signing key.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// The names of the credentials and of the encrypted key files.
const (
	CredAgentKey  = "agent-key"
	CredNebulaKey = "nebula-key"
	SealedSigning = "signing.key.enc"
	SealedNebula  = "nebula.key.enc"
	// ProtectionFile is the file of `-make-wrapping-keys` (in the data directory) with the seal of the credentials:
	// tpm or host (dpapi: the agent on Windows writes it).
	ProtectionFile = "key-protection"
)

// SealedKeys are the keys of the device as files encrypted with the two wrapping keys.
type SealedKeys struct {
	Dir             string
	Signing, Nebula []byte // the wrapping keys (32 bytes each)
}

var _ Keys = SealedKeys{}

func (k SealedKeys) dir(slot string) string { return filepath.Join(k.Dir, slot) }

func (k SealedKeys) stores(slot string) (signing, nebula *keystore.Store, err error) {
	if signing, err = keystore.New(k.dir(slot), k.Signing); err != nil {
		return nil, nil, err
	}
	if nebula, err = keystore.New(k.dir(slot), k.Nebula); err != nil {
		return nil, nil, err
	}
	return signing, nebula, nil
}

// Make writes a new Nebula key and a new signing key, encrypted.
func (k SealedKeys) Make(slot string) ([]byte, sign.Signer, error) {
	if err := os.MkdirAll(k.dir(slot), 0o750); err != nil {
		return nil, nil, err
	}
	ss, ns, err := k.stores(slot)
	if err != nil {
		return nil, nil, err
	}
	nebPub, nebPriv, err := pki.NewNebulaKey()
	if err != nil {
		return nil, nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	if err := ss.Write(SealedSigning, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return nil, nil, err
	}
	if err := ns.WriteMode(SealedNebula, pki.MarshalNebulaPrivateKeyPEM(nebPriv), 0o640); err != nil {
		return nil, nil, err
	}
	return nebPub, sign.NewEd25519Signer(priv), nil
}

// Signer decrypts the signing key of the slot.
func (k SealedKeys) Signer(slot string) (sign.Signer, error) {
	ss, _, err := k.stores(slot)
	if err != nil {
		return nil, err
	}
	b, err := ss.Read(SealedSigning)
	if err != nil {
		return nil, err
	}
	return parseSigningKey(b, SealedSigning)
}

// parseSigningKey reads an Ed25519 PKCS#8 PEM key.
func parseSigningKey(b []byte, name string) (sign.Signer, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s is not PEM", name)
	}
	key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not Ed25519", name)
	}
	return sign.NewEd25519Signer(priv), nil
}

// NebulaPrivate decrypts the Nebula key of the slot.
func (k SealedKeys) NebulaPrivate(slot string) ([]byte, error) {
	_, ns, err := k.stores(slot)
	if err != nil {
		return nil, err
	}
	return ns.Read(SealedNebula)
}

// NebulaPublic returns the public key of the Nebula key of the slot.
func (k SealedKeys) NebulaPublic(slot string) ([]byte, error) {
	b, err := k.NebulaPrivate(slot)
	if err != nil {
		return nil, err
	}
	return NebulaPublicOf(b)
}

// Complete reports whether both encrypted files of the slot exist.
func (k SealedKeys) Complete(slot string) bool {
	for _, f := range []string{SealedNebula, SealedSigning} {
		if _, err := os.Stat(filepath.Join(k.dir(slot), f)); err != nil {
			return false
		}
	}
	return true
}

// Promote moves the files of next/ into the directory (the name in the additional data stays the same).
func (k SealedKeys) Promote() error {
	for _, f := range []string{SealedNebula, SealedSigning} {
		if err := os.Rename(filepath.Join(k.dir(SlotNext), f), filepath.Join(k.Dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Discard removes the files of next/.
func (k SealedKeys) Discard() error { return os.RemoveAll(k.dir(SlotNext)) }

// Created returns the modification time of the encrypted signing key.
func (k SealedKeys) Created() (time.Time, error) {
	fi, err := os.Stat(filepath.Join(k.Dir, SealedSigning))
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

// credentialKeys returns the two wrapping keys of the credential directory of the unit (nil: none: plain files).
func credentialKeys(credDir string) (signing, nebula []byte, err error) {
	if credDir == "" {
		return nil, nil, nil
	}
	signing, err = os.ReadFile(filepath.Join(credDir, CredAgentKey))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if nebula, err = os.ReadFile(filepath.Join(credDir, CredNebulaKey)); err != nil {
		return nil, nil, fmt.Errorf("agent: the credential %s without %s: %w", CredAgentKey, CredNebulaKey, err)
	}
	if len(signing) != 32 || len(nebula) != 32 {
		return nil, nil, errors.New("agent: a wrapping key of the credentials does not have 32 bytes")
	}
	return signing, nebula, nil
}

// supervisorKeys returns the two wrapping keys that the root supervisor of macOS gives through a pipe (ADR-0080; nil:
// none).
func supervisorKeys() (signing, nebula []byte, err error) {
	b, err := keystore.ReadPassedKeys(64)
	if err != nil || b == nil {
		return nil, nil, err
	}
	return b[:32], b[32:], nil
}

// migrate encrypts the plain keys of a slot (a device of an earlier release, or before the credentials existed). It
// removes the plain files only after a test decryption of the encrypted ones.
func (k SealedKeys) migrate(slot string) (bool, error) {
	plain := FileKeys{Dir: k.Dir}
	if !plain.Complete(slot) {
		return false, nil
	}
	ss, ns, err := k.stores(slot)
	if err != nil {
		return false, err
	}
	sb, err := os.ReadFile(filepath.Join(plain.dir(slot), "signing.key"))
	if err != nil {
		return false, err
	}
	nb, err := os.ReadFile(filepath.Join(plain.dir(slot), "nebula.key"))
	if err != nil {
		return false, err
	}
	if err := ss.Write(SealedSigning, sb); err != nil {
		return false, err
	}
	if err := ns.WriteMode(SealedNebula, nb, 0o640); err != nil {
		return false, err
	}
	// The test decryption: the same keys, else the plain files stay.
	if s2, err := ss.Read(SealedSigning); err != nil || string(s2) != string(sb) {
		return false, fmt.Errorf("agent: the test decryption of the signing key failed: %v", err)
	}
	if n2, err := ns.Read(SealedNebula); err != nil || string(n2) != string(nb) {
		return false, fmt.Errorf("agent: the test decryption of the Nebula key failed: %v", err)
	}
	for _, f := range []string{"signing.key", "nebula.key"} {
		if err := os.Remove(filepath.Join(plain.dir(slot), f)); err != nil {
			return false, err
		}
	}
	return true, nil
}

// KeyProtector is a key store that says its protection itself (S-66: the Android Keystore reports "keystore").
type KeyProtector interface {
	KeyProtection() string
}

// keyProtection returns the protection of the keys for the posture report: tpm, host, keychain (macOS), dpapi
// (Windows), keystore or none.
func keyProtection(keys Keys, dataDir string) string {
	if p, ok := keys.(KeyProtector); ok {
		return p.KeyProtection()
	}
	if _, ok := keys.(SealedKeys); !ok {
		return "none"
	}
	b, err := os.ReadFile(filepath.Join(dataDir, ProtectionFile))
	if err != nil {
		return "host"
	}
	switch p := strings.TrimSpace(string(b)); p {
	case "tpm", "keychain", "dpapi":
		return p
	}
	return "host"
}
