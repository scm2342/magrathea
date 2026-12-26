//go:build !magrathea_agent && !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/signer"
)

// The wrapping keys of the server process (ADR-0100): two systemd credentials in the data directory, made once by
// `magrathea server -make-wrapping-keys` (the unit magrathea-server-key). server-key encrypts the credential key and
// the share key; nebula-key (in the file server-nebula-key.cred, with the name nebula-key: the units of the server, of
// its Nebula and of its bridges load it under that name) encrypts the Nebula key and the keys of the bridges.
const (
	credServerKey       = "server-key"
	credServerNebulaKey = "nebula-key"
	serverKeyCred       = "server-key.cred"
	serverNebulaKeyCred = "server-nebula-key.cred"
)

// serverWrapKeys returns the wrapping keys of `server run`: the files of -wrapping-key and -nebula-wrapping-key (the
// protection "file": OpenBSD and FreeBSD), else the credentials of the unit ($CREDENTIALS_DIRECTORY; the seal in
// dir/key-protection). Without them, the start stops, unless allowPlain (question 611): then nil (plain key files).
func serverWrapKeys(dir, wrapFile, nebulaFile string, allowPlain bool) (*servernode.WrapKeys, error) {
	protection := signer.ProtectionFile
	if (wrapFile == "") != (nebulaFile == "") {
		return nil, errors.New("-wrapping-key and -nebula-wrapping-key go together")
	}
	if wrapFile == "" {
		if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
			wrapFile, nebulaFile = filepath.Join(d, credServerKey), filepath.Join(d, credServerNebulaKey)
			protection = signer.ProtectionHost
			if b, err := os.ReadFile(filepath.Join(dir, signerSealFile)); err == nil && strings.TrimSpace(string(b)) == "tpm" {
				protection = signer.ProtectionCredential
			}
			// A unit that loads no credential of the server (an older unit file): the same as no wrapping key.
			if _, err := os.Stat(wrapFile); errors.Is(err, os.ErrNotExist) {
				if _, err := os.Stat(nebulaFile); errors.Is(err, os.ErrNotExist) {
					wrapFile, nebulaFile = "", ""
				}
			}
		}
	}
	if wrapFile == "" {
		if allowPlain {
			return nil, nil
		}
		return nil, errors.New("no wrapping keys: the unit has no credentials server-key and nebula-key " +
			"(LoadCredentialEncrypted; the unit magrathea-server-key makes them), and no -wrapping-key and " +
			"-nebula-wrapping-key; -allow-plain-keys starts with plain key files (a lab, an emergency)")
	}
	w := &servernode.WrapKeys{Protection: protection}
	for _, f := range []struct {
		path string
		key  *[]byte
	}{{wrapFile, &w.Server}, {nebulaFile, &w.Nebula}} {
		b, err := os.ReadFile(f.path)
		if err != nil {
			return nil, fmt.Errorf("the wrapping key: %w", err)
		}
		if len(b) != 32 {
			return nil, fmt.Errorf("the wrapping key %s has %d bytes, not 32", f.path, len(b))
		}
		*f.key = b
	}
	return w, nil
}

// makeServerKeys makes the two credentials of the wrapping keys of the server process in dir (the data directory)
// when they do not exist, and the file key-protection with their seal (root; the unit magrathea-server-key).
func makeServerKeys(dir string) error {
	// The data directory (0750, the user magrathea) when it does not exist yet: root writes each file as a new file
	// (writeNoFollow, S-55).
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		if u, err := user.Lookup("magrathea"); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			if err := os.Chown(dir, uid, gid); err != nil {
				return err
			}
		}
	}
	return makeServerKeysWith(dir, hostTPM(), func(name, file, withKey string) error {
		return makeCredential(dir, name, file, withKey)
	})
}

// makeServerKeysWith: tpm is the TPM of the host; mk makes a credential. It refuses a new wrapping key while
// encrypted key files are there (a new key can not open them; the design review A7).
func makeServerKeysWith(dir string, tpm bool, mk func(name, file, withKey string) error) error {
	seal, withKey := "host", "host"
	if tpm {
		seal, withKey = "tpm", "host+tpm2"
	}
	creds := []struct{ name, file string }{{credServerKey, serverKeyCred}, {credServerNebulaKey, serverNebulaKeyCred}}
	var missing []string
	for _, c := range creds {
		if fi, err := os.Lstat(filepath.Join(dir, c.file)); err != nil || !fi.Mode().IsRegular() {
			missing = append(missing, c.file)
		}
	}
	if len(missing) > 0 {
		if enc, _ := filepath.Glob(filepath.Join(dir, "keys", "*.enc")); len(enc) > 0 {
			return fmt.Errorf("%s does not exist, but the server process has encrypted key files in %s: the keys of "+
				"this node are lost (a new wrapping key can not decrypt them); replace the node (refer to the runbooks "+
				"of the server nodes)", strings.Join(missing, " and "), filepath.Join(dir, "keys"))
		}
		for _, c := range creds {
			if err := mk(c.name, c.file, withKey); err != nil { // makeCredential skips a credential that exists
				return err
			}
		}
	} else if _, err := os.Lstat(filepath.Join(dir, signerSealFile)); err == nil {
		return nil
	}
	return writeNoFollow(dir, signerSealFile, []byte(seal+"\n"), 0o644)
}
