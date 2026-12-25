//go:build !magrathea_agent

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	iofs "io/fs"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/signer"
)

// signerMain is magrathea signer (F12 of the security review, ADR-0049): the keys of a server node in their own
// process; magrathea server run -signer-socket uses its socket.
func signerMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", defaultSignerDir, "data `dir`ectory of the signer: keys/ (encrypted) and issued.log")
	socket := fs.String("socket", defaultSignerSocket, "the Unix socket (0660; the unit gives the group)")
	wrap := fs.String("wrapping-key", "", "`file` with the wrapping key (32 bytes); default: $CREDENTIALS_DIRECTORY/wrapping-key "+
		"(systemd); without one: plain key files (a lab)")
	importFrom := fs.String("import", "", "first move the key files of this key `dir`ectory of the server node (keys/ of "+
		"its data directory) into the signer")
	importOnly := fs.Bool("import-only", false, "only the import, then end (the unit runs it as root before the start)")
	owner := fs.String("owner", "", "after the import, give the data directory to this `user` (and its group)")
	fingerprint := fs.String("fingerprint", "", "the network `fingerprint` (hex) for the check of the manifests; "+
		"default: from node.json of the server node at the import, when the signer has none")
	repair := fs.String("repair-fingerprint", "", "set the network `fingerprint` (hex) of the signer again, then end "+
		"(as root, with the signer stopped): the repair after a lost pin; there is no legacy mode")
	makeKey := fs.Bool("make-wrapping-key", false, "make the credential of the wrapping key (dir/wrapping-key.cred, with "+
		"systemd-creds: the TPM when the host has one), when there is none, then end (as root)")
	return func() int {
		if fs.NArg() != 0 {
			fs.Usage()
			return 2
		}
		if *repair != "" {
			if err := signer.RepairFingerprint(*dir, *repair); err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
				return exitCode(err)
			}
			fmt.Fprintf(x.stdout, "magrathea signer: the network fingerprint of %s is %s; start the signer again\n", *dir, *repair)
			return 0
		}
		if *makeKey {
			if err := makeWrappingKey(*dir); err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
				return exitCode(err)
			}
			return 0
		}
		files, protection, err := signerFiles(filepath.Join(*dir, "keys"), *wrap)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
			return exitCode(err)
		}
		if *importFrom != "" {
			n, ignored, err := signer.Import(*importFrom, files)
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: import from %s: %v\n", *importFrom, err)
				return exitCode(err)
			}
			if n > 0 {
				fmt.Fprintf(x.stderr, "magrathea signer: %d key files of %s moved into the signer\n", n, *importFrom)
			}
			if len(ignored) > 0 { // S-24: the signer has keys; key files in the directory of the server are not expected
				fmt.Fprintf(x.stderr, "magrathea signer: warning: the signer has keys; not imported from %s: %s (the server "+
					"process does not write key files: check the node, then remove them)\n", *importFrom, strings.Join(ignored, " "))
			}
		}
		// The trust anchor of the guard (question 179): as root, before the start; only when the signer has none.
		if *importFrom != "" || *fingerprint != "" {
			nodeJSON := ""
			if *importFrom != "" {
				nodeJSON = filepath.Join(filepath.Dir(filepath.Clean(*importFrom)), "node.json")
			}
			warn, err := signer.PinFingerprint(*dir, *fingerprint, nodeJSON)
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
				return exitCode(err)
			}
			if warn != "" {
				fmt.Fprintf(x.stderr, "magrathea signer: warning: %s\n", warn)
			}
		}
		if *owner != "" {
			if err := chownTree(*dir, *owner); err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
				return exitCode(err)
			}
		}
		if *importOnly {
			return 0
		}
		keys, err := signer.NewLocal(files, time.Now())
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
			return exitCode(err)
		}
		keys.Protection = protection
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := signer.Serve(ctx, *socket, keys, filepath.Join(*dir, "issued.log"), nil); err != nil {
			fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
			return exitCode(err)
		}
		return 0
	}
}

// signerSealFile is the file of the seal of the credential of the wrapping key (tpm or host; S-366), next to it.
const signerSealFile = "key-protection"

// makeWrappingKey makes dir/wrapping-key.cred when it does not exist (32 random bytes, encrypted by systemd-creds: the
// TPM2 and the host key when the host has a TPM, else the host key), and the file of its seal.
func makeWrappingKey(dir string) error {
	return makeWrappingKeyWith(dir, hostTPM(), func(withKey string) error {
		return makeCredential(dir, "wrapping-key", "wrapping-key.cred", withKey)
	})
}

// makeWrappingKeyWith: tpm is the TPM of the host; mk makes the credential with the seal withKey. A credential of an
// older release (made with the default of systemd-creds) gets the seal of the host.
func makeWrappingKeyWith(dir string, tpm bool, mk func(withKey string) error) error {
	seal, withKey := "host", "host"
	if tpm {
		seal, withKey = "tpm", "host+tpm2"
	}
	if fi, err := os.Lstat(filepath.Join(dir, "wrapping-key.cred")); err != nil || !fi.Mode().IsRegular() {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := mk(withKey); err != nil {
			return err
		}
	} else if _, err := os.Lstat(filepath.Join(dir, signerSealFile)); err == nil {
		return nil
	}
	return writeNoFollow(dir, signerSealFile, []byte(seal+"\n"), 0o644)
}

// chownTree gives the directory dir and its content to the user name and its primary group.
func chownTree(dir, name string) error {
	u, err := user.Lookup(name)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	return chownTreeWith(dir, func(r *os.Root, p string) error { return r.Lchown(p, uid, gid) })
}

// chownTreeWith changes the owner of each folder and each regular file with one link in dir (lchown). Inside an
// os.Root (S-21, release 0.26): root changes the owner, and the owner of the tree before can swap a directory for a
// symbolic link during the walk; the root keeps each path inside dir. S-367: not a hard link (a file with more than one
// link: the owner of the tree can link a file of the system into it; OpenBSD and FreeBSD have no protected_hardlinks),
// and no other type (FIFO, device, symbolic link).
func chownTreeWith(dir string, lchown func(r *os.Root, p string) error) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return iofs.WalkDir(r.FS(), ".", func(p string, _ iofs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := r.Lstat(p)
		if err != nil {
			return err
		}
		if !fi.IsDir() && (!fi.Mode().IsRegular() || linkCount(fi) > 1) {
			return nil
		}
		return lchown(r, p)
	})
}

// signerFiles returns the key files: encrypted with the wrapping key (the file, or the systemd credential), else
// plain; and the protection of the wrapping key (plan 57 step i).
func signerFiles(keysDir, wrapFile string) (signer.Files, string, error) {
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return nil, "", err
	}
	protection := signer.ProtectionFile
	if wrapFile == "" {
		if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
			// S-366: the seal of the credential (makeWrappingKey); without the file, the host key only.
			wrapFile, protection = filepath.Join(d, "wrapping-key"), signer.ProtectionHost
			if b, err := os.ReadFile(filepath.Join(filepath.Dir(keysDir), signerSealFile)); err == nil &&
				strings.TrimSpace(string(b)) == "tpm" {
				protection = signer.ProtectionCredential
			}
		}
	}
	if wrapFile == "" {
		// Under systemd (a unit), the credential must be there: never plain key files by mistake.
		if os.Getenv("INVOCATION_ID") != "" {
			return nil, "", errors.New("no wrapping key: the unit has no credential wrapping-key (LoadCredentialEncrypted)")
		}
		return signer.Plain(keysDir), signer.ProtectionNone, nil
	}
	key, err := os.ReadFile(wrapFile)
	if err != nil {
		return nil, "", fmt.Errorf("the wrapping key: %w", err)
	}
	files, err := keystore.New(keysDir, key)
	return files, protection, err
}
