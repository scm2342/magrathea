package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/signer"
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
	return func() int {
		if fs.NArg() != 0 {
			fs.Usage()
			return 2
		}
		files, err := signerFiles(filepath.Join(*dir, "keys"), *wrap)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea signer: %v\n", err)
			return 1
		}
		if *importFrom != "" {
			n, err := signer.Import(*importFrom, files)
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea signer: import from %s: %v\n", *importFrom, err)
				return 1
			}
			if n > 0 {
				fmt.Fprintf(x.stderr, "magrathea signer: %d key files of %s moved into the signer\n", n, *importFrom)
			}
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
		return signer.Plain(keysDir), nil
	}
	key, err := os.ReadFile(wrapFile)
	if err != nil {
		return nil, fmt.Errorf("the wrapping key: %w", err)
	}
	return keystore.New(keysDir, key)
}
