package servernode

import (
	"path/filepath"
	"testing"
)

// TestPrepareJoinIsNoCredentialNode: a prepared node has its own key for the credential key share (plans/23), but
// it is not a credential node: it must not offer its own key as the credential key of the network (a client
// would encrypt its records to a key that no other node has).
func TestPrepareJoinIsNoCredentialNode(t *testing.T) {
	dir := t.TempDir()
	if _, err := PrepareJoin(PrepareOptions{Dir: dir, Name: "n2", NebulaEndpoints: []string{"192.0.2.2:4242"},
		NodeConfig: NodeConfig{Listen: "127.0.0.1:1", APIEndpoints: []string{"https://127.0.0.1:1"},
			NebulaSocket: filepath.Join(dir, "neb.sock")}}); err != nil {
		t.Fatal(err)
	}
	files, err := newKeyFiles(filepath.Join(dir, "keys"), nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := readKey(files, credentialKeyFile, "MAGRATHEA CREDENTIAL KEY")
	if err != nil || pub != nil || priv != nil {
		t.Fatalf("a prepared node has a credential key: %v %v", pub != nil, err)
	}
}
