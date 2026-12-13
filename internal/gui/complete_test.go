package gui

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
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

func (f *fake) SetCredentials(_ context.Context, cr admin.Credentials) ([]string, error) {
	f.creds = append(f.creds, cr)
	if cr.TOTPSeed != nil && cr.TOTPCode != "123456" {
		return nil, errors.New("the TOTP code is not valid")
	}
	if cr.NewRecoveryCodes {
		return []string{"aaaa-bbbb", "cccc-dddd"}, nil
	}
	return nil, nil
}

// TestCredentialsPage (release 0.16.1, decision of the user): the first setup without a session (the password
// twice, the TOTP secret as a QR code and as text, the confirmation with a code, the recovery codes once); the
// mitigations: no-store, no secret in the URL, the secret only in the memory until the confirmation; the changes
// with a session.
func TestCredentialsPage(t *testing.T) {
	e := newEnv(t)
	e.login() // the cookie of the link (no session)
	e.f.noCredentials = true
	body := e.req("GET", "/credentials", nil, nil).Body.String()
	for _, want := range []string{"Set up your credentials", `autocomplete="new-password"`, "browser profile without extensions"} {
		if !strings.Contains(body, want) {
			t.Errorf("the setup page has no %q", want)
		}
	}
	if w := e.req("POST", "/credentials/start", url.Values{"password": {"short"}, "password2": {"short"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "nothing+changed") {
		t.Error("a short password")
	}
	if w := e.req("POST", "/credentials/start", url.Values{"password": {"a long password 1"}, "password2": {"another"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "not+the+same") {
		t.Error("two different passwords")
	}
	w := e.req("POST", "/credentials/start", url.Values{"password": {"a long password 1"}, "password2": {"a long password 1"}}, nil)
	page := w.Body.String()
	if w.Code != 200 || !strings.Contains(page, `class="qr"`) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the second step: %d %s", w.Code, w.Header())
	}
	id := page[strings.Index(page, `name="id" value="`)+len(`name="id" value="`):]
	id = id[:strings.Index(id, `"`)]
	e.f.creds = nil
	w = e.req("POST", "/credentials/confirm", url.Values{"id": {id}, "code": {"000000"}}, nil)
	if !strings.Contains(w.Header().Get("Location"), "not+valid") || strings.Contains(w.Header().Get("Location"), "a+long") {
		t.Errorf("a wrong code: %s", w.Header().Get("Location"))
	}
	w = e.req("POST", "/credentials/confirm", url.Values{"id": {id}, "code": {"123456"}}, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "aaaa-bbbb") || len(e.f.creds) != 2 {
		t.Fatalf("the confirmation: %d %v", w.Code, e.f.creds)
	}
	if cr := e.f.creds[1]; cr.Password != "a long password 1" || len(cr.TOTPSeed) == 0 || !cr.NewRecoveryCodes {
		t.Errorf("credentials: %+v", cr)
	}
	// The secret is gone after the use.
	if w := e.req("POST", "/credentials/confirm", url.Values{"id": {id}, "code": {"123456"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "no+longer+valid") {
		t.Error("the secret after its use")
	}
	// With credentials and a session: the changes.
	e.f.noCredentials = false
	e.f.session = true
	if body := e.req("GET", "/credentials", nil, nil).Body.String(); !strings.Contains(body, "Change the password") {
		t.Error("no change forms")
	}
	e.f.creds = nil
	if w := e.req("POST", "/credentials/recovery", url.Values{}, nil); !strings.Contains(w.Body.String(), "cccc-dddd") ||
		len(e.f.creds) != 1 || !e.f.creds[0].NewRecoveryCodes {
		t.Errorf("new recovery codes: %v", e.f.creds)
	}
}

// TestWebhookGUI (release 0.33, plan 41 §2.3): the section Webhook of Advanced; set (the review of a change set with
// the sealed secret) and remove; a short secret changes nothing.
func TestWebhookGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	if !strings.Contains(body, "<h2>Webhook</h2>") || !strings.Contains(body, "https://hooks.example.com") ||
		!strings.Contains(body, `value="alert.log_diverged"`) || !strings.Contains(body, "waiting 2") {
		t.Fatalf("the section: %s", body)
	}
	w := e.req("POST", "/advanced/webhook", url.Values{"url": {"https://hooks.example.com/n"}, "secret": {"short"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "nothing+changed") && !strings.Contains(loc, "nothing%20changed") {
		t.Errorf("a short secret: %q", loc)
	}
	e.apply(e.req("POST", "/advanced/webhook", url.Values{"url": {"https://hooks.example.com/n"},
		"events": {"device.pending", "alert.old_voter"}, "secret": {"a secret of the receiver"}}, nil))
	if op := e.f.lastOp().GetSetWebhook(); op.GetUrl() != "https://hooks.example.com/n" || len(op.GetEvents()) != 2 ||
		string(op.GetSealedSecret()) != "sealed" {
		t.Fatalf("set: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/advanced/webhook/remove", nil, nil))
	if !e.f.lastOp().GetSetWebhook().GetRemove() {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
}

// TestCredentialsRefused (release 0.36, plan 32 §2.11): with oidc.local_credentials refused, the page offers a user of
// an IdP no password and TOTP, names the IdP, and refuses the setup.
func TestCredentialsRefused(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.noCredentials, e.f.refusedIdp = true, "corp"
	body := e.req("GET", "/credentials", nil, nil).Body.String()
	if strings.Contains(body, "Set up your credentials") || !strings.Contains(body, "log in with corp") {
		t.Errorf("the page for a user of an IdP:\n%s", body)
	}
	w := e.req("POST", "/credentials/start", url.Values{"password": {"a long password 1"}, "password2": {"a long password 1"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "nothing+changed") || !strings.Contains(loc, "corp") {
		t.Errorf("the setup of a user of an IdP: %d %s", w.Code, loc)
	}
}

// TestBackupGUI (plan 44 §3.10): the automatic backups in Advanced (the status, the notice of a target that waits,
// the warning of WebDAV, the cancel, the set with the sealed secret, the policy, backup now) and the item of the
// dashboard; no secret in a page.
func TestBackupGUI(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/advanced", nil, nil).Body.String()
	for _, want := range []string{`<details class="section" id="backup"`, "Automatic backups: on (interval 24h0m0s", "Target offsite (webdav",
		"NOTICE: a change waits", "can delete and change the backups", `/advanced/backup/target/bkt_1/cancel`,
		`name="waiting" value="72h0m0s"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("the section has no %q: %s", want, body)
		}
	}
	e.apply(e.req("POST", "/advanced/backup/target/bkt_1/cancel", nil, nil))
	if e.f.lastOp().GetCancelBackupTarget().GetId() != "bkt_1" {
		t.Fatalf("cancel: %v", e.f.lastOp())
	}
	w := e.req("POST", "/advanced/backup/target", url.Values{"name": {"s3"}, "kind": {"s3"}, "endpoint": {"https://s3.example.org"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "nothing") {
		t.Errorf("a remote target without a secret: %q", loc)
	}
	e.apply(e.req("POST", "/advanced/backup/target", url.Values{"name": {"s3"}, "kind": {"s3"}, "endpoint": {"https://s3.example.org"},
		"region": {"eu-central-1"}, "bucket": {"b"}, "access_key": {"AKIA"}, "secret": {"the secret key"}, "object_lock": {"on"}}, nil))
	if tg := e.f.lastOp().GetSetBackupTarget().GetTarget(); tg.GetBucket() != "b" || !tg.GetObjectLock() ||
		string(tg.GetSealedSecret()) != "sealed" {
		t.Fatalf("set: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/advanced/backup/policy", url.Values{"enabled": {"on"}, "interval": {"12h"}, "max_age": {"25h"},
		"waiting": {"96h"}}, nil))
	if p := e.f.lastOp().GetSetBackupPolicy(); !p.GetEnabled() || p.GetIntervalMs() != 12*3600_000 || p.GetWaitingMs() != 96*3600_000 {
		t.Fatalf("policy: %v", e.f.lastOp())
	}
	e.req("POST", "/advanced/backup/run", nil, nil)
	if e.f.backupRuns != 1 {
		t.Fatalf("backup now: %d", e.f.backupRuns)
	}
	if d := e.req("GET", "/dashboard", nil, nil).Body.String(); !strings.Contains(d, "Backup target") || !strings.Contains(d, "offsite") ||
		strings.Contains(d, "the secret key") {
		t.Fatalf("the dashboard: %s", d)
	}
}

// TestListSpans (plan 55 §6): the span of the audit list (audit list -since), the removed users (user list
// -removed) and the number of revisions (change list -n).
func TestListSpans(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/audit", nil, nil).Body.String()
	if !e.now.Add(-24*time.Hour).Equal(e.f.auditSince) || !strings.Contains(body, `name="since" value="24h"`) {
		t.Fatalf("default span: %v\n%s", e.f.auditSince, body)
	}
	body = e.req("GET", "/audit?since=7d", nil, nil).Body.String()
	if !e.now.Add(-7*24*time.Hour).Equal(e.f.auditSince) || !strings.Contains(body, `name="since" value="7d"`) {
		t.Fatalf("span 7d: %v", e.f.auditSince)
	}
	if body = e.req("GET", "/audit?since=soon", nil, nil).Body.String(); !strings.Contains(body, "a duration such as") {
		t.Fatalf("a wrong span gives no error:\n%s", body)
	}
	if body = e.req("GET", "/users", nil, nil).Body.String(); strings.Contains(body, "carol") ||
		!strings.Contains(body, `name="removed"`) {
		t.Fatalf("the removed users without -removed:\n%s", body)
	}
	if body = e.req("GET", "/users?removed=on", nil, nil).Body.String(); !strings.Contains(body, "carol") ||
		!strings.Contains(body, "removed 2026-11-25") {
		t.Fatalf("the removed users are missing:\n%s", body)
	}
	if e.req("GET", "/changes", nil, nil); e.f.revLimit != 20 {
		t.Fatalf("default revisions: %d", e.f.revLimit)
	}
	if body = e.req("GET", "/changes?revisions=50", nil, nil).Body.String(); e.f.revLimit != 50 ||
		!strings.Contains(body, `name="revisions" value="50"`) {
		t.Fatalf("revisions 50: %d", e.f.revLimit)
	}
}

// TestRevokeLocal (plan 55 §6): revoke on the node that answers, also without quorum (device revoke -local): only
// with the name of the device typed again; not a change set.
func TestRevokeLocal(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if body := e.req("GET", "/devices", nil, nil).Body.String(); !strings.Contains(body, "/devices/dev_laptop/revoke-local") {
		t.Fatal("no form revoke-local")
	}
	if w := e.req("POST", "/devices/dev_laptop/revoke-local", url.Values{"confirm": {"phone"}}, nil); e.f.called("revoke-local laptop") ||
		!strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("revoke-local without the name: %s", w.Header().Get("Location"))
	}
	w := e.req("POST", "/devices/dev_laptop/revoke-local", url.Values{"confirm": {"laptop"}}, nil)
	if !e.f.called("revoke-local laptop") || !strings.Contains(w.Header().Get("Location"), urlQuery("revoked on this node")) {
		t.Fatalf("revoke-local: %s %q", w.Header().Get("Location"), e.f.calls)
	}
}

// TestTokenShow (plan 55 §6): the join text of a token whose value is on this device (token show), for example of
// an MCP proposal that another admin approved.
func TestTokenShow(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if body := e.req("GET", "/profiles", nil, nil).Body.String(); !strings.Contains(body, `action="/tokens/show"`) {
		t.Fatal("no form token show")
	}
	if w := e.req("POST", "/tokens/show", url.Values{"token": {"tok_other"}}, nil); !strings.Contains(w.Header().Get("Location"), "error") {
		t.Fatalf("an unknown token: %s", w.Header().Get("Location"))
	}
	loc := e.req("POST", "/tokens/show", url.Values{"token": {" tok_mcp "}}, nil).Header().Get("Location")
	if !strings.HasPrefix(loc, "/review/") {
		t.Fatalf("token show: %s", loc)
	}
	if body := e.req("GET", loc, nil, nil).Body.String(); !strings.Contains(body, "MGT1:secret-of-tok_mcp") {
		t.Fatalf("no join text:\n%s", body)
	}
}
