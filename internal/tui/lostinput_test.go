package tui

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// wantText is wantScreen for a text that can wrap: it compares the words of the screen, not its lines.
func wantText(t *testing.T, m *model, parts ...string) {
	t.Helper()
	s := strings.Join(strings.Fields(screen(m)), " ")
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Fatalf("screen without %q:\n%s", p, screen(m))
		}
	}
}

// TestActionErrorStays (plan 67 B12, TUI-02): the error of an action stays after the automatic refresh; the next
// action or r clears it.
func TestActionErrorStays(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	m := start(t, f)
	keys(t, m, "C")
	wantScreen(t, m, "This device is always on")
	run(t, m, tickMsg{})
	wantScreen(t, m, "This device is always on")
	keys(t, m, "T") // the next action replaces it
	dontWantScreen(t, m, "This device is always on")
	wantScreen(t, m, "Closed: ")
	keys(t, m, "C", "r")
	dontWantScreen(t, m, "This device is always on")
}

// TestLongNoticesWrap (plan 67 B12, TUI-03): the notices of This device and a long status line wrap; the next step
// at their end stays on the screen.
func TestLongNoticesWrap(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, docsWaiting: 1, docsRestricted: true,
		forgot: &localv1.ForgetResponse{Deleted: true, Revoked: true, JoinFile: "/var/lib/magrathea/home.mgjoin",
			HostRulesStay: true}}
	m := start(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 30})
	wantText(t, m, "until you accept: 1 document (magrathea consent list)")
	keys(t, m, "F", "h", "ome", "enter")
	wantText(t, m, "Revoked: the device left the network.", "delete the join file /var/lib/magrathea/home.mgjoin.",
		`run "sudo magrathea gateway release", or restart the computer.`)
	for i, l := range strings.Split(screen(m), "\n") {
		if w := len([]rune(l)); w > 80 {
			t.Errorf("line %d has %d columns: %q", i, w, l)
		}
	}
}

// TestPolicyEditStays (plan 67 B12, TUI-07): e in the review of a policy edits again; a cancel keeps the file and
// tells its path; the next e continues the edit.
func TestPolicyEditStays(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	f := adminFake(t)
	m := loggedIn(t, f)
	var got []string
	var path string
	m.o.RunEditor = func(p string) tea.Cmd {
		path = p
		old, _ := os.ReadFile(p)
		got = append(got, string(old))
		if err := os.WriteFile(p, append(old, "allow from group:eng to group:servers tcp/443\n"...), 0o600); err != nil {
			t.Fatal(err)
		}
		return func() tea.Msg { return editorDoneMsg{} }
	}
	keys(t, m, "5", "e")
	wantScreen(t, m, "Set the policy", "Review: risk medium", "e edit again")
	keys(t, m, "e")
	if len(got) != 2 || strings.Count(got[1], "tcp/443") != 1 {
		t.Fatalf("the second edit got %q", got)
	}
	wantScreen(t, m, "Set the policy", "Review: risk medium")
	run(t, m, tea.WindowSizeMsg{Width: 250, Height: 30}) // the path of the test in one line
	keys(t, m, "n")
	wantText(t, m, "Cancelled; nothing changed. Your edit stays in "+path)
	if b, err := os.ReadFile(path); err != nil || strings.Count(string(b), "tcp/443") != 2 {
		t.Fatalf("the edit after the cancel: %q %v", b, err)
	}
	keys(t, m, "e")
	if len(got) != 3 || strings.Count(got[2], "tcp/443") != 2 {
		t.Fatalf("the edit after the cancel got %q", got)
	}
	keys(t, m, "y")
	wantScreen(t, m, "Set the policy: applied, revision 8.")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the file stays after the change: %v", err)
	}
}

// TestSelectionFollowsRow (plan 67 B12, TUI-09): after a refresh the cursor stays on the same object, also when new
// rows come before it; when the object of the open details is gone, the details close.
func TestSelectionFollowsRow(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2", "j")
	if d := m.selectedDevice(); d.GetName() != "laptop" {
		t.Fatalf("selected %q", d.GetName())
	}
	f.devices = append([]*apiv1.Device{{Name: "tablet", State: apiv1.DeviceState_DEVICE_STATE_PENDING, Owner: "carol"}},
		f.devices...)
	keys(t, m, "r")
	if d := m.selectedDevice(); d.GetName() != "laptop" {
		t.Fatalf("after a new row: selected %q", d.GetName())
	}
	keys(t, m, "enter")
	f.devices = slices.DeleteFunc(slices.Clone(f.devices), func(d *apiv1.Device) bool { return d.GetName() == "laptop" })
	keys(t, m, "r")
	if m.details {
		t.Fatal("the details of a device that is gone stay open")
	}
	wantText(t, m, "laptop is gone")
}

// TestNoticeNamesDocumentsView (plan 67 TUI-03): with a session, the notice of a document names the view Documents
// and its key, not the command of the terminal; without a session, it names the command.
func TestNoticeNamesDocumentsView(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1", UserId: "usr_1"}, docsWaiting: 1,
		session: &signv1.Session{UserId: "usr_1", ExpiresMs: now.Add(time.Hour).UnixMilli()}}
	m := start(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 30})
	wantText(t, m, "1 document to read (view Documents, key A)")
	dontWantScreen(t, m, "magrathea consent list")
}
