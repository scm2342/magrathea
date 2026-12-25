package labels

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/consent"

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

// TestValue: the frontends show a label for an internal value; an unknown value stays as it is (plan 67 B10,
// ANDROID-20).
func TestValue(t *testing.T) {
	for _, c := range []struct{ kind, value, want string }{
		{"state", "pending", "pending (waits for the approval of your admin)"},
		{"state", "quarantined", "quarantined (waits for the approval of your admin)"},
		{"state", "revoked", "revoked"},
		{"exit-mode", "default-on", "on by default"},
		{"exit-mode", "optional", "optional"},
		{"certificate", "operational", "certificate"},
		{"certificate", "bootstrap", "join certificate"},
		{"rule", "simple", "you can change it"},
		{"rule", "locked", "only your admin can change it"},
		{"document", "debug-grant", "debug grant"},
		{"document", "exit-notice", "notice before the full tunnel"},
		{"document", "new-type", "new-type"},
		{"other", "x", "x"},
	} {
		if got := Value(c.kind, c.value); got != c.want {
			t.Errorf("Value(%q, %q) = %q, want %q", c.kind, c.value, got, c.want)
		}
	}
}

// TestDocumentTypes: each document type of internal/consent has a label.
func TestDocumentTypes(t *testing.T) {
	for _, typ := range []string{consent.TypeTerms, consent.TypeAnnouncement, consent.TypePrivacy, consent.TypeExitNotice,
		consent.TypeGuest, consent.TypeCarrier, consent.TypeLockedSettings, consent.TypeRole, consent.TypeAccessReview,
		consent.TypeBreakGlass, consent.TypeBackupKey, consent.TypeDeviceApproval, consent.TypeReporting,
		consent.TypeDebugGrant} {
		if Value("document", typ) == typ && typ != consent.TypeAnnouncement {
			t.Errorf("document type %s has no label", typ)
		}
	}
}
