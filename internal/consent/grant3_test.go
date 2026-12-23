package consent

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestDebugGrantLimits3 (plan 65 §5, question 556): the limits of the generator version 3. A session without an end
// has no longest session and not the scope logs (question 559); without the end by the user there is no pause.
func TestDebugGrantLimits3(t *testing.T) {
	g, err := NormalizeDebugGrant(&signv1.DebugGrant{NoSessionEnd: true, MaxSessionMs: 3600_000,
		Scopes: []string{"network", "state"}, NoUserEnd: true, PauseMs: 7200_000, EndMs: 1_900_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if g.GetMaxSessionMs() != 0 || g.GetPauseMs() != 0 || !g.GetNoSessionEnd() || !g.GetNoUserEnd() ||
		g.GetEndMs() != 1_900_000_000_000 {
		t.Errorf("the normalized limits: %v", g)
	}
	for want, in := range map[string]*signv1.DebugGrant{
		"no scope logs":     {NoSessionEnd: true, Scopes: []string{"logs"}},
		"the end of the":    {EndMs: -1},
		"longest session":   {MaxSessionMs: 25 * 3600_000},
		"the pause must be": {PauseMs: 60_000},
	} {
		if _, err := NormalizeDebugGrant(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v, want %q", in, err, want)
		}
	}
	// The defaults of the version 2 stay.
	if g, _ := NormalizeDebugGrant(&signv1.DebugGrant{}); g.GetMaxSessionMs() != DefaultGrantSession.Milliseconds() ||
		g.GetPauseMs() != DefaultGrantPause.Milliseconds() {
		t.Errorf("the defaults: %v", g)
	}
}

// TestDebugGrantText3 (plan 65 §5): the text of the version 3 tells the user each new setting.
func TestDebugGrantText3(t *testing.T) {
	end := time.Date(2027, 6, 30, 12, 0, 0, 0, time.UTC).UnixMilli()
	for _, c := range []struct {
		g    *signv1.DebugGrant
		want []string
	}{
		{&signv1.DebugGrant{MaxSessionMs: 3600_000, Scopes: []string{"state"}, PauseMs: 86400_000, EndMs: end},
			[]string{"A session is at most 1 hour long.", "You can end a session at each time; then no admin can start a " +
				"new session for 1 day.", "This grant ends on 2027-06-30 12:00 UTC."}},
		{&signv1.DebugGrant{NoSessionEnd: true, Scopes: []string{"state"}, NoUserEnd: true},
			[]string{"A session has no end.", "You can not end a session of an admin. You can end it only when you " +
				"withdraw this grant", "This grant has no end.", "A notification can be turned off on the device."}},
	} {
		text := DebugGrantTextVersion(c.g, 3)
		for _, w := range c.want {
			if !strings.Contains(text, w) {
				t.Errorf("no %q in:\n%s", w, text)
			}
		}
	}
	// The new limits only in the text of the version 3: an older text can not name them.
	g := &signv1.DebugGrant{NoSessionEnd: true, Scopes: []string{"state"}}
	d := &apiv1.Document{Id: "doc_1", Kind: KindGrant, Type: TypeDebugGrant, Text: DebugGrantTextVersion(g, 2),
		Generator: 2, DebugGrant: g}
	if err := CheckGrantText(d); err == nil || !strings.Contains(err.Error(), "version 3") {
		t.Errorf("the new limits in a text of the version 2: %v", err)
	}
}
