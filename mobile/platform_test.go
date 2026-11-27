package mobile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// fakePlatform is the Kotlin part in the tests: P-256 keys and an AES-GCM key in memory (the Android Keystore).
type fakePlatform struct {
	t       testing.TB
	mu      sync.Mutex
	keys    map[string]*ecdsa.PrivateKey
	aead    cipher.AEAD
	changed atomic.Int32
}

func newFakePlatform(t testing.TB) *fakePlatform {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	b, _ := aes.NewCipher(k)
	aead, _ := cipher.NewGCM(b)
	return &fakePlatform{t: t, keys: map[string]*ecdsa.PrivateKey{}, aead: aead}
}

func (p *fakePlatform) NewSigningKey(alias string) ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.keys[alias] = k
	p.mu.Unlock()
	return k.PublicKey.Bytes()
}

func (p *fakePlatform) Sign(alias string, msg []byte) ([]byte, error) {
	p.mu.Lock()
	k, ok := p.keys[alias]
	p.mu.Unlock()
	if !ok {
		return nil, errors.New("no key " + alias)
	}
	sum := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, k, sum[:])
}

func (p *fakePlatform) DeleteKey(alias string) error {
	p.mu.Lock()
	delete(p.keys, alias)
	p.mu.Unlock()
	return nil
}

func (p *fakePlatform) aliases() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.keys)
}

func (p *fakePlatform) Seal(plain []byte) ([]byte, error) {
	iv := make([]byte, p.aead.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	return p.aead.Seal(iv, iv, plain, nil), nil
}

func (p *fakePlatform) Open(sealed []byte) ([]byte, error) {
	n := p.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("short")
	}
	return p.aead.Open(nil, sealed[:n], sealed[n:], nil)
}

func (p *fakePlatform) Log(priority int, msg string) { p.t.Logf("[%d] %s", priority, msg) }

func (p *fakePlatform) Changed() { p.changed.Add(1) }
