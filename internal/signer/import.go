package signer

import (
	"os"
	"path/filepath"
)

// keyFiles are the files of the keys of a node that the signer has (ADR-0049); the other files of the key
// directory (nebula.key, the credential keys, node-cert.pb) stay with the node.
var keyFiles = []string{"node.key", "vote.key", "node-old.key", "node-old.since", "node-next.key", "vote-next.key",
	CACurrent + ".key", CACurrent + ".crt", CANext + ".key", CANext + ".crt", CAProposed + ".key", CAProposed + ".crt"}

// Import moves the key files of the key directory from of a server node into to (the migration to the signer, and
// the keys of a new node from server init or server join): each file is written into to, then removed in from.
// It returns the number of the moved files.
func Import(from string, to Files) (int, error) {
	n := 0
	for _, name := range keyFiles {
		b, err := os.ReadFile(filepath.Join(from, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return n, err
		}
		if err := to.Write(name, b); err != nil {
			return n, err
		}
		if err := os.Remove(filepath.Join(from, name)); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
