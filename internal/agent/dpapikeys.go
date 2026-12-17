package agent

// The wrapping keys of a Windows device (plan 52 §4, question 418): the agent makes the two wrapping keys itself and
// keeps them as DPAPI blobs of the machine scope in its state folder (the ACL: SYSTEM, Administrators, the agent).
// The device keys are SealedKeys, as with the credentials of systemd. magrathea nebula (the service Magrathea,
// LocalSystem) opens nebula-key.dpapi itself (internal/nebularun).

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// The files of the DPAPI blobs in the data directory.
const (
	DPAPIAgentKey  = "agent-key.dpapi"
	DPAPINebulaKey = "nebula-key.dpapi"
)

// blobProtector encrypts the wrapping keys (internal/dpapi on Windows; nil: not on this platform).
type blobProtector interface {
	Protect(data []byte, name string) ([]byte, error)
	Unprotect(blob []byte, name string) ([]byte, error)
}

// dpapiKeys returns the two wrapping keys of the blobs in dir. Without both blobs and without encrypted device keys
// (the first start, or a first start that stopped between the two files), it makes two new keys. Encrypted device
// keys without the blobs are an error: new wrapping keys can not open them. nil, nil, nil: no protector.
func dpapiKeys(dir string, p blobProtector) (signing, nebula []byte, err error) {
	if p == nil {
		return nil, nil, nil
	}
	signing, serr := readBlob(dir, DPAPIAgentKey, CredAgentKey, p)
	nebula, nerr := readBlob(dir, DPAPINebulaKey, CredNebulaKey, p)
	switch {
	case serr == nil && nerr == nil:
		return signing, nebula, writeProtection(dir)
	case serr != nil && !errors.Is(serr, os.ErrNotExist):
		return nil, nil, serr
	case nerr != nil && !errors.Is(nerr, os.ErrNotExist):
		return nil, nil, nerr
	}
	if sealedExist(filepath.Join(dir, "keys")) {
		return nil, nil, fmt.Errorf("agent: encrypted device keys in %s without %s and %s: restore the two files, "+
			"or remove the device and join again", filepath.Join(dir, "keys"), DPAPIAgentKey, DPAPINebulaKey)
	}
	signing, nebula = make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(signing); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(nebula); err != nil {
		return nil, nil, err
	}
	if err := writeBlob(dir, DPAPINebulaKey, CredNebulaKey, nebula, p); err != nil {
		return nil, nil, err
	}
	if err := writeBlob(dir, DPAPIAgentKey, CredAgentKey, signing, p); err != nil {
		return nil, nil, err
	}
	return signing, nebula, writeProtection(dir)
}

func readBlob(dir, file, name string, p blobProtector) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, err
	}
	key, err := p.Unprotect(b, name)
	if err != nil {
		return nil, fmt.Errorf("agent: %s does not open: %w", file, err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("agent: the key of %s does not have 32 bytes", file)
	}
	return key, nil
}

func writeBlob(dir, file, name string, key []byte, p blobProtector) error {
	b, err := p.Protect(key, name)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, file+".new")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, file))
}

// sealedExist reports whether an encrypted device key exists in a slot.
func sealedExist(keysDir string) bool {
	for _, slot := range []string{SlotCurrent, SlotNext} {
		for _, f := range []string{SealedSigning, SealedNebula} {
			if _, err := os.Stat(filepath.Join(keysDir, slot, f)); err == nil {
				return true
			}
		}
	}
	return false
}

// writeProtection writes the protection dpapi for the posture report, when it is not there.
func writeProtection(dir string) error {
	path := filepath.Join(dir, ProtectionFile)
	if b, err := os.ReadFile(path); err == nil && string(b) == "dpapi\n" {
		return nil
	}
	return os.WriteFile(path, []byte("dpapi\n"), 0o644)
}
