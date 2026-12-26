package servernode

// The keys of the server process (ADR-0100, plan 69 §3): the credential key, the share key, the Nebula key of the
// node and the keys of its WireGuard bridges. With the two wrapping keys of the unit (the systemd credentials
// server-key and nebula-key; on OpenBSD and FreeBSD two files of the server user), each key is a file
// keys/<name>.enc (internal/keystore: AES-256-GCM, the file name in the additional data). server-key encrypts the
// credential key and the share key; nebula-key encrypts the Nebula key and the keys of the bridges, which magrathea
// nebula and the bridge supervisor decrypt with the same credential. server init, server join and server restore
// run before the unit and write plain files; the next start encrypts them (migrate).

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/wgbridge"
)

// The key files of the server process in keys/.
const (
	credentialKeyFile = "credential.key"
	shareKeyFile      = "credential-share.key"
	nebulaKeyFile     = "nebula.key"
	sealedExt         = ".enc"
)

// WrapKeys are the two wrapping keys of the server process (32 bytes each) and the protection of their seal
// (signer.ProtectionCredential, ProtectionHost or ProtectionFile).
type WrapKeys struct {
	Server, Nebula []byte
	Protection     string
}

// keyFiles are the key files of the server process in dir (keys/ of the data directory): encrypted with the
// wrapping keys, or plain files without them (server init, server join, -allow-plain-keys, the tests).
type keyFiles struct {
	dir            string
	server, nebula *keystore.Store // nil: plain files
	protection     string
}

func newKeyFiles(dir string, w *WrapKeys) (*keyFiles, error) {
	k := &keyFiles{dir: dir, protection: signer.ProtectionNone}
	if w == nil {
		return k, nil
	}
	var err error
	if k.server, err = keystore.New(dir, w.Server); err != nil {
		return nil, fmt.Errorf("servernode: the wrapping key server-key: %w", err)
	}
	if k.nebula, err = keystore.New(dir, w.Nebula); err != nil {
		return nil, fmt.Errorf("servernode: the wrapping key nebula-key: %w", err)
	}
	k.protection = cmp.Or(w.Protection, signer.ProtectionHost)
	return k, nil
}

// isNebulaKey reports whether the key file name (without .enc) belongs to the wrapping key nebula-key: the Nebula
// key of the node and the keys of its bridges.
func isNebulaKey(name string) bool {
	return name == nebulaKeyFile || strings.HasSuffix(name, wgbridge.NebKeyExt) || strings.HasSuffix(name, wgbridge.WGKeyExt)
}

// isServerKey reports whether name (without .enc) is a key file of the server process.
func isServerKey(name string) bool {
	return name == credentialKeyFile || name == shareKeyFile || isNebulaKey(name)
}

// keyMode is the mode of the key file name: 0640 for the keys that the group of Nebula reads, else 0600.
func keyMode(name string) os.FileMode {
	if isNebulaKey(name) {
		return 0o640
	}
	return 0o600
}

func (k *keyFiles) store(name string) *keystore.Store {
	if isNebulaKey(name) {
		return k.nebula
	}
	return k.server
}

func (k *keyFiles) sealed() bool { return k.server != nil }

func (k *keyFiles) path(name string) string { return filepath.Join(k.dir, name) }

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// errNoWrap is the error of an encrypted key file without a wrapping key: the node never makes a new key in its place
// (a new share key, a node that is no credential node).
func errNoWrap(enc string) error {
	return fmt.Errorf("servernode: keys/%s is encrypted, and the server process has no wrapping key (the credentials "+
		"server-key and nebula-key of the unit magrathea-server, or -wrapping-key and -nebula-wrapping-key): the node "+
		"does not start; give it its wrapping keys (refer to the runbooks of the server nodes)", enc)
}

// read returns the key name: of name.enc when it exists, else of the plain file; nil without a file.
func (k *keyFiles) read(name string) ([]byte, error) {
	enc := name + sealedExt
	if fileExists(k.path(enc)) {
		s := k.store(name)
		if s == nil {
			return nil, errNoWrap(enc)
		}
		return s.Read(enc)
	}
	b, err := os.ReadFile(k.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// write stores the key name: only name.enc with the wrapping key (and the plain file goes), else the plain file.
func (k *keyFiles) write(name string, content []byte) error {
	s := k.store(name)
	if s == nil {
		return generation.WriteFileAtomic(k.path(name), content, keyMode(name))
	}
	if err := s.WriteMode(name+sealedExt, content, keyMode(name)); err != nil {
		return err
	}
	return k.removePlain(name)
}

// remove deletes the key name (both forms).
func (k *keyFiles) remove(name string) error {
	for _, f := range []string{name + sealedExt, name} {
		if err := os.Remove(k.path(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return generation.SyncDir(k.dir)
}

func (k *keyFiles) removePlain(name string) error {
	err := os.Remove(k.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return generation.SyncDir(k.dir)
}

// nebulaKeyPath is the path of the Nebula key of the node in its Nebula configuration: nebula.key.enc with the
// wrapping keys (magrathea nebula decrypts it with the credential nebula-key).
func (k *keyFiles) nebulaKeyPath() string {
	if k.nebula != nil {
		return k.path(nebulaKeyFile + sealedExt)
	}
	return k.path(nebulaKeyFile)
}

// bridgeKeys are the keys of the WireGuard bridges of the node in the same folder, with the same wrapping key.
func (k *keyFiles) bridgeKeys() *wgbridge.Keys {
	return &wgbridge.Keys{Dir: k.dir, Store: k.nebula}
}

// migrate encrypts the plain key files of the server process at the start, before the first use of a key (ADR-0100):
// it removes the temporary files of an earlier write, writes <name>.enc, reads it back and compares the key, then
// removes the plain file. The plain files of nebula-key (the Nebula key and the keys of the bridges) stay until the
// Nebula of the node has a generation with the encrypted path (pending; refreshNebula removes them). An encrypted
// file without a wrapping key, one that does not open, or two files with different keys stop the start.
func (k *keyFiles) migrate() (pending []string, migrated []string, err error) {
	entries, err := os.ReadDir(k.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var plain []string
	for _, e := range entries {
		name := e.Name()
		// 1. The temporary files of an earlier write (generation.WriteFileAtomic: <name>.tmp-*): a plain copy can be
		// in one.
		if base, _, ok := strings.Cut(name, ".tmp-"); ok && isServerKey(strings.TrimSuffix(base, sealedExt)) {
			if err := os.Remove(k.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, nil, err
			}
			continue
		}
		if !e.Type().IsRegular() {
			continue
		}
		if base, ok := strings.CutSuffix(name, sealedExt); ok && isServerKey(base) {
			if k.store(base) == nil {
				return nil, nil, errNoWrap(name)
			}
			continue
		}
		if isServerKey(name) {
			plain = append(plain, name)
		}
	}
	if err := generation.SyncDir(k.dir); err != nil {
		return nil, nil, err
	}
	if !k.sealed() {
		return nil, nil, nil
	}
	slices.Sort(plain)
	for _, name := range plain {
		s, enc := k.store(name), name+sealedExt
		content, err := os.ReadFile(k.path(name))
		if err != nil {
			return nil, nil, err
		}
		if fileExists(k.path(enc)) {
			// An interruption after the write of name.enc: the encrypted file wins when it has the same key.
			got, err := s.Read(enc)
			if err != nil {
				return nil, nil, fmt.Errorf("servernode: keys/%s and keys/%s are both there, and keys/%s does not "+
					"open with the wrapping key: the node does not start (no automatic choice; refer to the runbooks "+
					"of the server nodes): %w", name, enc, enc, err)
			}
			if !bytes.Equal(got, content) {
				return nil, nil, fmt.Errorf("servernode: keys/%s and keys/%s have different keys: the node does not "+
					"start (no automatic choice; refer to the runbooks of the server nodes)", name, enc)
			}
		} else {
			// 2. Write name.enc (atomic, the directory synced), read it back, decrypt it, compare the key.
			if err := s.WriteMode(enc, content, keyMode(name)); err != nil {
				return nil, nil, err
			}
			got, err := s.Read(enc)
			if err != nil || !bytes.Equal(got, content) {
				_ = os.Remove(k.path(enc))
				return nil, nil, fmt.Errorf("servernode: the test decryption of keys/%s failed; keys/%s stays: %v",
					enc, name, err)
			}
			migrated = append(migrated, name)
		}
		if isNebulaKey(name) {
			pending = append(pending, name)
			continue
		}
		// 4. Remove the plain file.
		if err := k.removePlain(name); err != nil {
			return nil, nil, err
		}
	}
	return pending, migrated, nil
}

// weakerProtection returns the weaker one of two protections of the keys of a node (plan 69 §3.6): credential, then
// host, then file, then none. An unknown value counts as none.
func weakerProtection(a, b string) string {
	rank := func(p string) int {
		switch p {
		case signer.ProtectionCredential:
			return 3
		case signer.ProtectionHost:
			return 2
		case signer.ProtectionFile:
			return 1
		}
		return 0
	}
	switch ra, rb := rank(a), rank(b); {
	case ra == 0 || rb == 0:
		return signer.ProtectionNone
	case ra <= rb:
		return a
	default:
		return b
	}
}

// PlainKeyFiles returns the plain key files of the server process in the data directory dir (the tests of ADR-0100:
// with the wrapping keys, none stays after the start).
func PlainKeyFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "keys"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		base, _, tmp := strings.Cut(n, ".tmp-")
		if isServerKey(n) || (tmp && isServerKey(strings.TrimSuffix(base, sealedExt))) {
			out = append(out, n)
		}
	}
	return out, nil
}
