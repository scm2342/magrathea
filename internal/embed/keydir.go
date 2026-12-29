package embed

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/keystore"
)

// The protection of the keys of an instance (plan 73 §4; WorkloadEnrollBody.keys).
const (
	KeysMemory    = "memory"
	KeysFile      = "file"
	KeysEncrypted = "encrypted"
)

// stateFile is the file of the state in the key directory; lockFile keeps a second process out.
const (
	stateFile = "instance"
	lockFile  = "lock"
)

// state is the content of the state file: the keys and the last enrollment or renewal with the current certificate.
// A start with a valid certificate needs no server node.
type state struct {
	Version     int    `json:"v"` // 1
	Fingerprint []byte `json:"fingerprint"`
	DeviceID    string `json:"device_id"`
	Instance    string `json:"instance"`
	NebulaKey   []byte `json:"nebula_key"`  // the private X25519 key
	SigningKey  []byte `json:"signing_key"` // the seed of the Ed25519 key
	Cert        []byte `json:"cert"`        // the operational certificate (PEM)
	// Manifests are the manifests from version 1 (each a serialized Signed); Bundle is the configuration without the
	// caller table (the table has logins: it is not written to the disk).
	Manifests [][]byte `json:"manifests"`
	Bundle    []byte   `json:"bundle"`
}

// keyDir is the key directory of an instance (plan 73 §4): only for the user of the process, with a lock against a
// second process. With a wrapping key the state file is encrypted (ADR-0062: AES-256-GCM, the file name in the
// additional data).
type keyDir struct {
	dir    string
	store  *keystore.Store // nil: not encrypted
	unlock func()
}

// openKeyDir checks the directory (it makes it when it does not exist), and takes its lock.
func openKeyDir(dir string, wrap []byte) (*keyDir, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("embed: the key directory %q is not an absolute path", dir)
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("embed: the key directory: %w", err)
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	unlock, err := lockDir(filepath.Join(dir, lockFile))
	if err != nil {
		return nil, err
	}
	k := &keyDir{dir: dir, unlock: unlock}
	if wrap != nil {
		if k.store, err = keystore.New(dir, wrap); err != nil {
			unlock()
			return nil, fmt.Errorf("embed: %w", err)
		}
	}
	return k, nil
}

// protection is the protection of the keys of the directory.
func (k *keyDir) protection() string {
	if k.store != nil {
		return KeysEncrypted
	}
	return KeysFile
}

// load reads the state; nil without a state file.
func (k *keyDir) load() (*state, error) {
	raw, err := readState(filepath.Join(k.dir, stateFile)) // S-638: no link, a regular file only for the user
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil && k.store != nil {
		raw, err = k.store.Open(stateFile, raw)
	}
	if err != nil {
		return nil, fmt.Errorf("embed: the state: %w", err)
	}
	st := &state{}
	if err := json.Unmarshal(raw, st); err != nil || st.Version != 1 || len(st.SigningKey) != ed25519.SeedSize ||
		len(st.NebulaKey) != 32 {
		return nil, errors.New("embed: the state file is not valid")
	}
	return st, nil
}

// save writes the state (mode 0600, atomic).
func (k *keyDir) save(st *state) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if k.store != nil {
		return k.store.Write(stateFile, raw)
	}
	return generation.WriteFileAtomic(filepath.Join(k.dir, stateFile), raw, 0o600)
}

// remove deletes the state (after the instance left its network).
func (k *keyDir) remove() error {
	err := os.Remove(filepath.Join(k.dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// close releases the lock.
func (k *keyDir) close() {
	if k.unlock != nil {
		k.unlock()
		k.unlock = nil
	}
}
