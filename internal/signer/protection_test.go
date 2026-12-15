package signer

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestKeyProtectionInfo (plan 57 step i): the signer tells the server node how it keeps the wrapping key of its keys
// (Local.Protection), for the report to the network.
func TestKeyProtectionInfo(t *testing.T) {
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	_ = os.MkdirAll(keysDir, 0o700)
	newKeysDir(t, keysDir)
	local, err := NewLocal(Plain(keysDir), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	local.Protection = ProtectionFile
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sock := filepath.Join(dir, "signer.sock")
	go func() { _ = Serve(ctx, sock, local, filepath.Join(dir, "issued.log"), func() {}) }()
	var c *Client
	for i := 0; ; i++ {
		if c, err = Dial(ctx, sock); err == nil || i > 100 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.KeyProtection(ctx); err != nil || p != "file" {
		t.Errorf("the protection: %q %v", p, err)
	}
}
