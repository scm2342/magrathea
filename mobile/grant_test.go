package mobile

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestDebugNotices (release 0.40, plan 47 §6.1): the card of the app for a session of an admin under the debug grant,
// without the name of the admin; and SetGrant refuses a hash that is not hex, and works only with the running core.
func TestDebugNotices(t *testing.T) {
	until := time.Now().Add(time.Hour).UnixMilli()
	got := DebugNotices(`{"debugAdminUntilMs":"` + strconv.FormatInt(until, 10) + `"}`)
	if !strings.HasPrefix(got, "An admin started a debug session on this device until ") || strings.Contains(got, "magrathea") {
		t.Errorf("the notice: %q", got)
	}
	if DebugNotices(`{}`) != "" || DebugNotices("not json") != "" {
		t.Error("a notice without a session")
	}
	// Plan 65 §5: without an end, and only the withdrawal ends it (the app has no command lines).
	got = DebugNotices(`{"debugAdminUntilMs":"9223372036854775807","debugAdminNoUserEnd":true}`)
	if !strings.Contains(got, "without an end") || !strings.Contains(got, "Only the withdrawal of the debug grant ends it") ||
		strings.Contains(got, "magrathea") {
		t.Errorf("the notice of a session without an end: %q", got)
	}
	c := &Core{}
	if err := c.SetGrant("doc_1", "zz", true); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Errorf("a bad hash: %v", err)
	}
	if err := c.SetGrant("doc_1", "abcd", true); err == nil || !strings.Contains(err.Error(), "Connect") {
		t.Errorf("without the core: %v", err)
	}
	if _, err := c.Grants(); err == nil {
		t.Error("the grants without the core")
	}
}
