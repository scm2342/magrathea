package gui

import (
	"context"
	"net/url"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func (f *fake) Rollout(context.Context) (*apiv1.GetRolloutResponse, error) {
	if !f.halted {
		return &apiv1.GetRolloutResponse{}, nil
	}
	return &apiv1.GetRolloutResponse{StartIndex: 40, Revision: 9, State: "halted", Reason: "canary web failed",
		Held: 12, Canaries: []*apiv1.Canary{{Name: "web", State: "failed: rollback"}}}, nil
}

func (f *fake) Backup(context.Context) (*apiv1.BackupResponse, error) {
	f.record("backup")
	return &apiv1.BackupResponse{Backup: []byte("age-encryption.org/v1 …")}, nil
}

// TestCompleteAdminFunctions (a bug of release 0.16: the GUI did not have all admin functions): create a group, the
// groups of a device, suspend and activate, the retention of the audit log, the halted rollout and continue, the
// recipients and the download of a backup.
func TestCompleteAdminFunctions(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if body := e.req("GET", "/groups", nil, nil).Body.String(); !strings.Contains(body, "Add a group") {
		t.Error("no form to add a group")
	}
	e.apply(e.req("POST", "/groups", url.Values{"name": {"kiosks"}, "description": {"the kiosks"}}, nil))
	if op := e.f.lastOp().GetCreateGroup(); op.GetId() != "grp_new" || op.GetName() != "kiosks" || op.GetDescription() != "the kiosks" {
		t.Fatalf("create group: %v", e.f.lastOp())
	}
	body := e.req("GET", "/devices", nil, nil).Body.String()
	for _, want := range []string{"/devices/dev_laptop/suspend", "/devices/dev_laptop/groups"} {
		if !strings.Contains(body, want) {
			t.Errorf("the devices page has no %q", want)
		}
	}
	e.apply(e.req("POST", "/devices/dev_laptop/groups", url.Values{"groups": {"dev db"}}, nil))
	if op := e.f.lastOp().GetSetDeviceGroups(); op.GetDeviceId() != "dev_laptop" || strings.Join(op.GetGroupIds(), ",") != "grp_dev,grp_db" {
		t.Fatalf("device groups: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/devices/dev_laptop/suspend", url.Values{}, nil))
	if op := e.f.lastOp().GetSetDeviceState(); op.GetDeviceId() != "dev_laptop" || op.GetState() != "suspended" {
		t.Fatalf("suspend: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/devices/dev_laptop/activate", url.Values{}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
		t.Error("activate of an active device")
	}
	if body := e.req("GET", "/audit", nil, nil).Body.String(); !strings.Contains(body, "/audit/retention") {
		t.Error("no form for the retention")
	}
	e.apply(e.req("POST", "/audit/retention", url.Values{"days": {"90"}}, nil))
	if op := e.f.lastOp().GetSetAuditRetention(); op.GetRetentionMs() != 90*86400_000 {
		t.Fatalf("retention: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/audit/retention", url.Values{"days": {"7"}}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
		t.Error("a retention of 7 days")
	}
	e.f.halted = true
	if body := e.req("GET", "/changes", nil, nil).Body.String(); !strings.Contains(body, "halted") || !strings.Contains(body, "canary web") {
		t.Error("no rollout on the changes page")
	}
	e.apply(e.req("POST", "/rollout/continue", url.Values{}, nil))
	if op := e.f.lastOp().GetContinueRollout(); op.GetStartIndex() != 40 {
		t.Fatalf("continue: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/advanced/backup/recipients", url.Values{"recipients": {"age1abc\nage1def"}}, nil))
	if op := e.f.lastOp().GetSetBackupRecipients(); strings.Join(op.GetRecipients(), " ") != "age1abc age1def" {
		t.Fatalf("recipients: %v", e.f.lastOp())
	}
	w := e.req("POST", "/advanced/backup", url.Values{}, nil)
	if !e.f.called("backup") || !strings.Contains(w.Header().Get("Content-Disposition"), "magrathea-backup-") ||
		!strings.HasPrefix(w.Body.String(), "age-encryption.org") {
		t.Errorf("backup download: %d %v", w.Code, w.Header())
	}
}
