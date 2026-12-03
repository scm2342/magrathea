package mobile

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// keystoreKeys are the keys of the device on Android (question 126): the signing key in the Android Keystore (an
// alias for each slot), the Nebula key encrypted by the AES key of the app in the Keystore. keys.json has the
// aliases, the public keys and the encrypted Nebula keys; a new keys.json (atomic) is the Promote of a rotation.
type keystoreKeys struct {
	p    Platform
	path string
	mu   sync.Mutex
}

type keySlot struct {
	Alias      string `json:"alias"`
	SigningPub []byte `json:"signing_pub"`
	NebulaKey  []byte `json:"nebula_key"` // the PEM, sealed
	NebulaPub  []byte `json:"nebula_pub"`
	CreatedMs  int64  `json:"created_ms"`
}

type keyFile struct {
	Slots map[string]*keySlot `json:"slots"`
}

var _ agent.Keys = (*keystoreKeys)(nil)

// KeyProtection reports the keys of the phone (ADR-0039): the signing key in the Android Keystore, the Nebula key
// sealed by it (S-66: not "plain files").
func (k *keystoreKeys) KeyProtection() string { return "keystore" }

func newKeystoreKeys(p Platform, dir string) *keystoreKeys {
	return &keystoreKeys{p: p, path: filepath.Join(dir, "keys.json")}
}

func (k *keystoreKeys) load() (*keyFile, error) {
	f := &keyFile{Slots: map[string]*keySlot{}}
	b, err := os.ReadFile(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, f); err != nil {
		return nil, fmt.Errorf("keys.json: %w", err)
	}
	if f.Slots == nil {
		f.Slots = map[string]*keySlot{}
	}
	return f, nil
}

func (k *keystoreKeys) save(f *keyFile) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.path), 0o700); err != nil {
		return err
	}
	return generation.WriteFileAtomic(k.path, b, 0o600)
}

// aliases are the Keystore aliases of all slots ("Forget network": the app deletes them after the state).
func (k *keystoreKeys) aliases() []string {
	f, err := k.load()
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range f.Slots {
		out = append(out, s.Alias)
	}
	return out
}

func (k *keystoreKeys) slot(name string) (*keySlot, error) {
	f, err := k.load()
	if err != nil {
		return nil, err
	}
	s, ok := f.Slots[name]
	if !ok {
		return nil, fmt.Errorf("keys: slot %q: %w", name, os.ErrNotExist)
	}
	return s, nil
}

// Make makes a Keystore key with a new alias and a Nebula key; the key of an older alias in the slot is removed.
func (k *keystoreKeys) Make(slot string) ([]byte, sign.Signer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, nil, err
	}
	alias := "magrathea-signing-" + hex.EncodeToString(rnd[:])
	pub, err := k.p.NewSigningKey(alias)
	if err != nil {
		return nil, nil, fmt.Errorf("keystore: %w", err)
	}
	if err := sign.CheckDeviceKey(pub); err != nil || len(pub) != sign.P256KeySize {
		_ = k.p.DeleteKey(alias)
		return nil, nil, fmt.Errorf("keystore: the public key is not a P-256 point (%d bytes)", len(pub))
	}
	nebPub, nebPriv, err := pki.NewNebulaKey()
	if err != nil {
		return nil, nil, err
	}
	sealed, err := k.p.Seal(pki.MarshalNebulaPrivateKeyPEM(nebPriv))
	if err != nil {
		_ = k.p.DeleteKey(alias)
		return nil, nil, fmt.Errorf("keystore: seal: %w", err)
	}
	f, err := k.load()
	if err != nil {
		return nil, nil, err
	}
	old := f.Slots[slot]
	f.Slots[slot] = &keySlot{Alias: alias, SigningPub: pub, NebulaKey: sealed, NebulaPub: nebPub,
		CreatedMs: time.Now().UnixMilli()}
	if err := k.save(f); err != nil {
		_ = k.p.DeleteKey(alias)
		return nil, nil, err
	}
	if old != nil {
		_ = k.p.DeleteKey(old.Alias)
	}
	return nebPub, &keystoreSigner{p: k.p, alias: alias, pub: sign.DeviceKey(pub)}, nil
}

func (k *keystoreKeys) Signer(slot string) (sign.Signer, error) {
	s, err := k.slot(slot)
	if err != nil {
		return nil, err
	}
	return &keystoreSigner{p: k.p, alias: s.Alias, pub: sign.DeviceKey(s.SigningPub)}, nil
}

func (k *keystoreKeys) NebulaPublic(slot string) ([]byte, error) {
	s, err := k.slot(slot)
	if err != nil {
		return nil, err
	}
	return s.NebulaPub, nil
}

func (k *keystoreKeys) NebulaPrivate(slot string) ([]byte, error) {
	s, err := k.slot(slot)
	if err != nil {
		return nil, err
	}
	b, err := k.p.Open(s.NebulaKey)
	if err != nil {
		return nil, fmt.Errorf("keystore: open the Nebula key: %w", err)
	}
	return b, nil
}

func (k *keystoreKeys) Complete(slot string) bool { _, err := k.slot(slot); return err == nil }

// Promote writes keys.json with the next keys as the current keys, then removes the old Keystore key.
func (k *keystoreKeys) Promote() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	f, err := k.load()
	if err != nil {
		return err
	}
	next, ok := f.Slots[agent.SlotNext]
	if !ok {
		return nil
	}
	old := f.Slots[agent.SlotCurrent]
	f.Slots[agent.SlotCurrent] = next
	delete(f.Slots, agent.SlotNext)
	if err := k.save(f); err != nil {
		return err
	}
	if old != nil && old.Alias != next.Alias {
		_ = k.p.DeleteKey(old.Alias)
	}
	return nil
}

func (k *keystoreKeys) Discard() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	f, err := k.load()
	if err != nil {
		return err
	}
	next, ok := f.Slots[agent.SlotNext]
	if !ok {
		return nil
	}
	delete(f.Slots, agent.SlotNext)
	if err := k.save(f); err != nil {
		return err
	}
	_ = k.p.DeleteKey(next.Alias)
	return nil
}

func (k *keystoreKeys) Created() (time.Time, error) {
	s, err := k.slot(agent.SlotCurrent)
	if err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(s.CreatedMs), nil
}

// keystoreSigner signs with a key in the Android Keystore.
type keystoreSigner struct {
	p     Platform
	alias string
	pub   sign.PublicKey
}

func (s *keystoreSigner) Public() sign.PublicKey { return s.pub }

func (s *keystoreSigner) Sign(msg []byte) ([]byte, error) { return s.p.Sign(s.alias, msg) }
