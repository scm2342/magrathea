package nebularun

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/scm2342/magrathea/internal/dpapi"
)

// TestNebulaWrapOfDPAPI (plan 52 §4): the service gives the path of nebula-key.dpapi; Nebula opens the blob with the
// name nebula-key, not a blob of agent-key.
func TestNebulaWrapOfDPAPI(t *testing.T) {
	wrap := bytes.Repeat([]byte{9}, 32)
	dir := t.TempDir()
	write := func(name string) string {
		b, err := dpapi.Protect(wrap, name)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name+".dpapi")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv(DPAPIKeyEnv, write("nebula-key"))
	if got, err := nebulaWrap(); err != nil || !bytes.Equal(got, wrap) {
		t.Fatalf("nebulaWrap = %x, %v", got, err)
	}
	t.Setenv(DPAPIKeyEnv, write("agent-key"))
	if _, err := nebulaWrap(); err == nil {
		t.Fatal("the blob of agent-key opened as nebula-key")
	}
	t.Setenv(DPAPIKeyEnv, filepath.Join(dir, "missing"))
	if _, err := nebulaWrap(); err == nil {
		t.Fatal("a missing blob")
	}
}
