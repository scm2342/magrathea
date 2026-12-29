// Package keystore keeps the key files of the signer encrypted (F12 of the security review, ADR-0049): AES-256-GCM
// with a wrapping key from a systemd credential, the file name in the additional data (a key file under another
// name does not open). Without the wrapping key, the files give nothing.
package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/scm2342/magrathea/internal/generation"
)

const magic = "MGKEY1\n"

// Store is a directory of encrypted key files.
type Store struct {
	dir  string
	aead cipher.AEAD
}

// New returns the store of dir with the wrapping key (32 bytes).
func New(dir string, wrap []byte) (*Store, error) {
	if len(wrap) != 32 {
		return nil, fmt.Errorf("keystore: the wrapping key has %d bytes, not 32", len(wrap))
	}
	block, err := aes.NewCipher(wrap)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir, aead: aead}, nil
}

func checkName(name string) error {
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return fmt.Errorf("keystore: %q is not a file name", name)
	}
	return nil
}

func (s *Store) aad(name string) []byte { return []byte("magrathea/v1/key-file\x00" + name) }

// Write encrypts content into the file name (0600, atomic).
func (s *Store) Write(name string, content []byte) error { return s.WriteMode(name, content, 0o600) }

// WriteMode is Write with the mode of the file (for example 0640: the Nebula key of a device, which the process of
// Nebula in the group reads; the content is encrypted).
func (s *Store) WriteMode(name string, content []byte, mode os.FileMode) error {
	if err := checkName(name); err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := append([]byte(magic), nonce...)
	out = s.aead.Seal(out, nonce, content, s.aad(name))
	return generation.WriteFileAtomic(filepath.Join(s.dir, name), out, mode)
}

// Read decrypts the file name.
func (s *Store) Read(name string) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return nil, err
	}
	return s.Open(name, raw)
}

// Open decrypts the content raw of the file name that the caller read itself (for example without links).
func (s *Store) Open(name string, raw []byte) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	n := len(magic) + s.aead.NonceSize()
	if len(raw) < n+s.aead.Overhead() || string(raw[:len(magic)]) != magic {
		return nil, fmt.Errorf("keystore: %s is not an encrypted key file", name)
	}
	out, err := s.aead.Open(nil, raw[len(magic):n], raw[n:], s.aad(name))
	if err != nil {
		return nil, fmt.Errorf("keystore: %s does not open with the wrapping key (another host, or changed): %w", name, err)
	}
	return out, nil
}

// Exists reports whether the file name exists.
func (s *Store) Exists(name string) bool {
	_, err := os.Stat(filepath.Join(s.dir, name))
	return err == nil
}

// Rename moves the key from to to (encrypted again: the name is in the additional data).
func (s *Store) Rename(from, to string) error {
	b, err := s.Read(from)
	if err != nil {
		return err
	}
	if err := s.Write(to, b); err != nil {
		return err
	}
	return os.Remove(filepath.Join(s.dir, from))
}

// Remove deletes the key file name (no error if it does not exist).
func (s *Store) Remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(s.dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
