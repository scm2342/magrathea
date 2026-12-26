package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// TestNetworkAccessForTheApp (plan 68 §4.5, USE-08): the app gets the state, the due time in milliseconds (it formats
// it in the local time zone) and the text without a command of the CLI; "Log in" in the warning and after the end.
func TestNetworkAccessForTheApp(t *testing.T) {
	soon := strconv.FormatInt(time.Now().Add(time.Hour).UnixMilli(), 10)
	later := strconv.FormatInt(time.Now().Add(5*time.Hour).UnixMilli(), 10)
	for _, tc := range []struct {
		name, status, state, text string
		login, short              bool
	}{
		{"information", `{"confirmDueMs":"` + later + `","confirmLimitMs":"28800000","userDevice":true}`, "information",
			"Network access until", false, true},
		{"warning", `{"confirmDueMs":"` + soon + `","confirmLimitMs":"28800000","userDevice":true}`, "warning",
			"Log in to continue.", true, true},
		{"ended at a disconnect", `{"accessEndedMs":"1","confirmLimitMs":"28800000","userDevice":true}`, "ended",
			"Network access ended at the disconnect. Log in to start it again.", true, true},
		{"service device", `{"confirmDueMs":"` + soon + `"}`, "warning", "an admin must confirm this device.", false, false},
		{"nothing", `{"userDevice":true}`, "", "", false, false},
	} {
		var got networkAccess
		if err := json.Unmarshal([]byte(NetworkAccess(tc.status)), &got); err != nil {
			t.Fatal(err)
		}
		if got.State != tc.state || !strings.Contains(got.Text, tc.text) || got.Login != tc.login || got.Short != tc.short ||
			strings.Contains(got.Text, "magrathea") || strings.Contains(strings.ToLower(got.Text), "session") {
			t.Errorf("%s: %+v", tc.name, got)
		}
		if tc.state != "" && tc.state != "ended" && got.DueMs == 0 {
			t.Errorf("%s: no due time", tc.name)
		}
	}
}

// TestAfterLogin (plan 68 §4.6): a login that confirmed the phone gives the result and removes the mark of
// connection.end_session, also while the agent does not run; a failed confirmation keeps the mark.
func TestAfterLogin(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "access-ended")
	c := &Core{dir: dir}
	if err := os.WriteFile(mark, []byte(`{"since_ms":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.afterLogin(&admin.Client{Confirmation: &apiv1.DeviceConfirmation{Result: "failed", Reason: "no-quorum"}})
	if _, err := os.Stat(mark); err != nil || c.LoginResult() == "" || c.LoginRenews() {
		t.Fatalf("a failed confirmation: the mark %v, the result %q", err, c.LoginResult())
	}
	c.afterLogin(&admin.Client{Confirmation: &apiv1.DeviceConfirmation{Result: "confirmed", ConfirmLimitMs: 8 * 3600_000,
		ConfirmDueMs: time.Now().Add(8 * time.Hour).UnixMilli()}})
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("the mark stays after a confirmation: %v", err)
	}
	if r := c.LoginResult(); !strings.HasPrefix(r, "Network access until") || !c.LoginRenews() {
		t.Errorf("the result: %q", r)
	}
	// S-550: a login without a confirmation (the confirmation limit is off) removes the mark too.
	if err := os.WriteFile(mark, []byte(`{"since_ms":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.afterLogin(&admin.Client{})
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("the mark stays after a login without a confirmation: %v", err)
	}
	if c.LoginResult() != "" || c.LoginRenews() {
		t.Errorf("the result without a confirmation: %q, renews %v", c.LoginResult(), c.LoginRenews())
	}
}

// TestDisconnectNoteForTheApp (plan 68 §4.6): the question before "Disconnect" says that the next connect needs a
// login, only with connection.end_session and a confirmation limit of 24 hours or shorter of a user device.
func TestDisconnectNoteForTheApp(t *testing.T) {
	for _, tc := range []struct {
		status, want string
	}{
		{`{"endSession":true,"confirmLimitMs":"28800000","userDevice":true}`, "You must log in at the next connect."},
		{`{"endSession":true,"confirmLimitMs":"2592000000","userDevice":true}`, ""},
		{`{"confirmLimitMs":"28800000","userDevice":true}`, ""},
		{`{"endSession":true,"confirmLimitMs":"28800000"}`, ""},
		{`not json`, ""},
	} {
		if got := DisconnectNote(tc.status); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.status, got, tc.want)
		}
	}
}
