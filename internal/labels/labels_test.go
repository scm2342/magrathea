package labels

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func TestState(t *testing.T) {
	if s := State(apiv1.DeviceState_DEVICE_STATE_QUARANTINED); s != "quarantined" {
		t.Fatal(s)
	}
	if !Waiting(apiv1.DeviceState_DEVICE_STATE_PENDING) || Waiting(apiv1.DeviceState_DEVICE_STATE_ACTIVE) {
		t.Fatal("Waiting")
	}
}

// TestFrontendsUseTheTable (plan 67 B10): the frontends take the names of the device states and the lists of the
// roles from this package, not from an own copy. The state machine, the server and the consent documents are the
// sources of the rules, not frontends.
func TestFrontendsUseTheTable(t *testing.T) {
	copies := []string{
		"func stateName(",
		`TrimPrefix(s.String(), "DEVICE_STATE_")`,
		`"owner", "admin", "approver", "viewer"`,
	}
	for _, dir := range []string{"../../cmd", "../../internal", "../../mobile"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "labels", "fsm", "server", "consent":
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, c := range copies {
				if strings.Contains(string(b), c) {
					t.Errorf("%s has an own copy (%s): use internal/labels", p, c)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
