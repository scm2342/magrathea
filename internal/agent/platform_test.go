package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// memKeys are the keys of Android in the tests: a P-256 signing key (on Android: in the Keystore) and the Nebula
// key in memory (on Android: wrapped by a Keystore key).
type memKeys struct {
	mu    sync.Mutex
	slots map[string]*memSlot
}

type memSlot struct {
	signer  sign.Signer
	nebPriv []byte
	created time.Time
}

func newMemKeys() *memKeys { return &memKeys{slots: map[string]*memSlot{}} }

func (k *memKeys) Make(slot string) ([]byte, sign.Signer, error) {
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub, priv, err := pki.NewNebulaKey()
	if err != nil {
		return nil, nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.slots[slot] = &memSlot{signer: sign.NewP256Signer(pk), nebPriv: pki.MarshalNebulaPrivateKeyPEM(priv), created: time.Now()}
	return pub, k.slots[slot].signer, nil
}

func (k *memKeys) slot(slot string) (*memSlot, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	s, ok := k.slots[slot]
	if !ok {
		return nil, fmt.Errorf("slot %q: %w", slot, os.ErrNotExist)
	}
	return s, nil
}

func (k *memKeys) Signer(slot string) (sign.Signer, error) {
	s, err := k.slot(slot)
	if err != nil {
		return nil, err
	}
	return s.signer, nil
}

func (k *memKeys) NebulaPrivate(slot string) ([]byte, error) {
	s, err := k.slot(slot)
	if err != nil {
		return nil, err
	}
	return s.nebPriv, nil
}

func (k *memKeys) NebulaPublic(slot string) ([]byte, error) {
	b, err := k.NebulaPrivate(slot)
	if err != nil {
		return nil, err
	}
	return NebulaPublicOf(b)
}

func (k *memKeys) Complete(slot string) bool { _, err := k.slot(slot); return err == nil }

func (k *memKeys) Promote() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if s, ok := k.slots[SlotNext]; ok {
		k.slots[SlotCurrent] = s
		delete(k.slots, SlotNext)
	}
	return nil
}

func (k *memKeys) Discard() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.slots, SlotNext)
	return nil
}

func (k *memKeys) Created() (time.Time, error) {
	s, err := k.slot(SlotCurrent)
	if err != nil {
		return time.Time{}, err
	}
	return s.created, nil
}

// inprocNebula counts the reloads (on Android: Nebula in the same process).
type inprocNebula struct{ reloads atomic.Int32 }

func (n *inprocNebula) Reload() error { n.reloads.Add(1); return nil }
func (n *inprocNebula) Hostmap() ([]nebulactl.Tunnel, error) {
	return nil, errors.New("no hostmap in the test")
}
func (n *inprocNebula) CloseTunnel(string) error { return nil }

// TestPlatformKeys (plan 28): an agent with the keys of Android (P-256 signing key, no key files) and an
// in-process Nebula joins, renews and rotates its keys.
func TestPlatformKeys(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	keys, neb := newMemKeys(), &inprocNebula{}
	opts := Options{Dir: dir, Log: quiet, DeadMan: -1, Keys: keys, Nebula: neb, NoStub: true}
	// The gate key/device-p256 opens when the version report of the node is applied (after its election).
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		_, err := New(opts).Join(ctx, n.joinText, "phone", "android", func(Confirmation) bool { return true })
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "(no report)") || time.Now().After(deadline) {
			t.Fatalf("join with a P-256 key: %v", err)
		}
	}
	if _, err := os.Stat(dir + "/keys/signing.key"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key file: %v", err)
	}
	if neb.reloads.Load() == 0 {
		t.Error("no reload of Nebula after the join")
	}
	a := New(opts)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if a.signer().Public().Algorithm != signv1.Algorithm_ALGORITHM_ECDSA_P256_SHA256 {
		t.Fatalf("signer %v", a.signer().Public().Algorithm)
	}
	old := a.signer().Public().Key
	age(t, a)
	if err := a.Step(ctx, a.newClient(), stepWait); err != nil {
		t.Fatalf("step with rotation: %v", err)
	}
	if a.state.KeyEpoch != 1 || string(a.signer().Public().Key) == string(old) || keys.Complete(SlotNext) {
		t.Fatalf("after the rotation: epoch %d", a.state.KeyEpoch)
	}
	if err := a.Step(ctx, a.newClient(), time.Second); err != nil {
		t.Fatalf("step with the new P-256 key: %v", err)
	}
}
