package main

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"github.com/scm2342/magrathea/internal/syscmd"
)

// signerMain is magrathea signer (F12 of the security review, ADR-0049): the keys of a server node in their own
// process; magrathea server run -signer-socket uses its socket.
func signerMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", "/var/lib/magrathea-signer", "data `dir`ectory of the signer: keys/ (encrypted) and issued.log")
	socket := fs.String("socket", "/run/magrathea-signer/signer.sock", "the Unix socket (0660; the unit gives the group)")
	wrap := fs.String("wrapping-key", "", "`file` with the wrapping key (32 bytes); default: $CREDENTIALS_DIRECTORY/wrapping-key "+
		"(systemd); without one: plain key files (a lab)")
	importFrom := fs.String("import", "", "first move the key files of this key `dir`ectory of the server node (keys/ of "+
		"its data directory) into the signer")
	importOnly := fs.Bool("import-only", false, "only the import, then end (the unit runs it as root before the start)")
	owner := fs.String("owner", "", "after the import, give the data directory to this `user` (and its group)")
	fingerprint := fs.String("fingerprint", "", "the network `fingerprint` (hex) for the check of the manifests "+
		"(ADR-0052); default: from node.json of the server node at the import, when the signer has none")
	repair := fs.String("repair-fingerprint", "", "set the network `fingerprint` (hex) of the signer again, then end "+
		"(as root, with the signer stopped; S-08, ADR-0057): the repair after a lost pin; there is no legacy mode")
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
				return 1
			}
			fmt.Fprintf(x.stdout, "magrathea signer: the network fingerprint of %s is %s; start the signer again\n", *dir, *repair)
			return 0
		}
		if *makeKey {
			if err := makeWrappingKey(*dir); err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
				return 1
			}
			return 0
		}
		files, err := signerFiles(filepath.Join(*dir, "keys"), *wrap)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
			return 1
		}
		if *importFrom != "" {
			n, ignored, err := signer.Import(*importFrom, files)
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: import from %s: %v\n", *importFrom, err)
				return 1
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
				return 1
			}
			if warn != "" {
				fmt.Fprintf(x.stderr, "magrathea signer: warning: %s\n", warn)
			}
		}
		if *owner != "" {
			if err := chownTree(*dir, *owner); err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
				return 1
			}
		}
		if *importOnly {
			return 0
		}
		keys, err := signer.NewLocal(files, time.Now())
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
			return 1
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := signer.Serve(ctx, *socket, keys, filepath.Join(*dir, "issued.log"), nil); err != nil {
			fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
			return 1
		}
		return 0
	}
}

// makeWrappingKey makes dir/wrapping-key.cred when it does not exist: 32 random bytes, encrypted by systemd-creds
// (TPM2 and the host key when the host has a TPM, else the host key).
func makeWrappingKey(dir string) error {
	return makeCredential(dir, "wrapping-key", "wrapping-key.cred", "")
}

// makeCredential makes dir/file when it does not exist: 32 random bytes, encrypted by systemd-creds with the name name
// (TPM2 and the host key when the host has a TPM, else the host key).
func makeCredential(dir, name, file, withKey string) error {
	cred := filepath.Join(dir, file)
	if fi, err := os.Lstat(cred); err == nil && fi.Mode().IsRegular() {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	args := []string{"encrypt", "--name=" + name}
	if withKey != "" {
		args = append(args, "--with-key="+withKey)
	}
	cmd, err := syscmd.Command(context.Background(), "systemd-creds", append(args, "-", "-")...)
	if err != nil {
		return err
	}
	cmd.Stdin = bytes.NewReader(key)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("systemd-creds encrypt: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return writeNoFollow(dir, file, out, 0o600)
}

// writeNoFollow writes the file name in dir as a new file and renames it into place (S-55): root writes into the
// data directory of a service user, and a link at the name must not make it write to the target of the link.
func writeNoFollow(dir, name string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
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
	// Inside an os.Root (S-21, release 0.26): root changes the owner, and the owner of the tree before can swap a
	// directory for a symbolic link during the walk; the root keeps each path inside dir.
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return iofs.WalkDir(r.FS(), ".", func(p string, _ iofs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return r.Lchown(p, uid, gid)
	})
}

// signerFiles returns the key files: encrypted with the wrapping key (the file, or the systemd credential), else
// plain.
func signerFiles(keysDir, wrapFile string) (signer.Files, error) {
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return nil, err
	}
	if wrapFile == "" {
		if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
			wrapFile = filepath.Join(d, "wrapping-key")
		}
	}
	if wrapFile == "" {
		// Under systemd (a unit), the credential must be there: never plain key files by mistake.
		if os.Getenv("INVOCATION_ID") != "" {
			return nil, errors.New("no wrapping key: the unit has no credential wrapping-key (LoadCredentialEncrypted)")
		}
		return signer.Plain(keysDir), nil
	}
	key, err := os.ReadFile(wrapFile)
	if err != nil {
		return nil, fmt.Errorf("the wrapping key: %w", err)
	}
	return keystore.New(keysDir, key)
}
