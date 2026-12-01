package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestCodeWarnings (S-17): the review of the approval of a waiting device warns when another waiting device has the
// same verification code.
func TestCodeWarnings(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.token("tok-a", "user", n.owner.user, "approval", 0)), nil)))
	mustApply(t, n.apply(n.enroll("tok-a", "pc-a", nil)))
	mustApply(t, n.apply(n.enroll("tok-a", "pc-b", nil)))
	var a string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'pc-a' AND state = 'pending'`).Scan(&a); err != nil {
		t.Fatal(err)
	}
	approve := ops(&raftv1.ApproveDevice{DeviceId: a})
	rv, err := Preview(t.Context(), n.db, n.owner.user, approve, n.now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(rv.Warnings, "\n"), "same code") {
		t.Errorf("a warning for different codes: %v", rv.Warnings)
	}
	verificationCode = func([]byte, []byte, bool) string { return "ABCD-EFGH" }
	t.Cleanup(func() { verificationCode = statemodel.VerificationCode })
	rv, err = Preview(t.Context(), n.db, n.owner.user, approve, n.now)
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(rv.Warnings, "\n"); !strings.Contains(w, "same code") || !strings.Contains(w, "pc-b") {
		t.Errorf("no warning for the same code: %v", rv.Warnings)
	}
}
