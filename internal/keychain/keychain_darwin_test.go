//go:build darwin

package keychain

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

// TestKey (ADR-0080, level A on the Mac): a key is made once, read back the same, and deleted.
func TestKey(t *testing.T) {
	service, account := "org.magrathea.test", fmt.Sprintf("test-%d", os.Getpid())
	t.Cleanup(func() { _ = Delete(service, account) })
	a, err := Key(service, account, 32)
	if err != nil {
		t.Skipf("no keychain in this session: %v", err)
	}
	b, err := Key(service, account, 32)
	if err != nil || !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatalf("the second read: %v", err)
	}
	if _, err := Key(service, account, 16); err == nil {
		t.Error("a key of another length accepted")
	}
	if err := Delete(service, account); err != nil {
		t.Fatal(err)
	}
	if b, err := Get(service, account); err != nil || b != nil {
		t.Errorf("after the delete: %v %v", b, err)
	}
}
