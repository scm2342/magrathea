package signer

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// keyFiles are the files of the keys of a node that the signer has (ADR-0049); the other files of the key
// directory (nebula.key, the credential keys, node-cert.pb) stay with the node.
var keyFiles = []string{"node.key", "vote.key", "node-old.key", "node-old.since", "node-next.key", "vote-next.key",
	CACurrent + ".key", CACurrent + ".crt", CANext + ".key", CANext + ".crt", CAProposed + ".key", CAProposed + ".crt"}

// Import moves the key files of the key directory from of a server node into to (the migration to the signer, and
// the keys of a new node from server init or server join): each file is written into to, then removed in from.
// It returns the number of the moved files.
//
// S-24 (SR-2026-12-02): only into a signer without keys. The unit runs the import at each start, and the server
// process owns the directory: in a signer with keys, a planted node-next.key or vote-next.key became the next key of
// the node (the rotation after a compromise gave the attacker the new keys). The files of from stay; ignored has
// their names (a warning for the admin).
func Import(from string, to Files) (moved int, ignored []string, err error) {
	has := to.Exists("node.key")
	for _, name := range keyFiles {
		p := filepath.Join(from, name)
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			continue
		}
		if has {
			ignored = append(ignored, name)
			continue
		}
		b, err := readRegular(p)
		if err != nil {
			return moved, ignored, err
		}
		if err := to.Write(name, b); err != nil {
			return moved, ignored, err
		}
		if err := os.Remove(filepath.Join(from, name)); err != nil {
			return moved, ignored, err
		}
		moved++
	}
	return moved, ignored, nil
}

// readRegular reads a regular file and never blocks on another type (S-369): the server user owns the directory, and a
// FIFO with the name of a key file blocked the import of root.
func readRegular(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	return io.ReadAll(f)
}
