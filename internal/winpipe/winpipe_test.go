package winpipe

import (
	"strings"
	"testing"
)

// TestServiceSID: the SID of a virtual account from the name of its service (known values of Windows).
func TestServiceSID(t *testing.T) {
	for name, want := range map[string]string{
		"TrustedInstaller": "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
		// The spike windows-peer (plans/spikes/windows-peer.md): NT SERVICE\WinPeer in the test VM.
		"WinPeer": "S-1-5-80-352795958-2118603508-645165097-3710435789-2410292464",
	} {
		if got := ServiceSID(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	if ServiceSID("winpeer") != ServiceSID("WinPeer") {
		t.Error("the name is not case sensitive")
	}
}

// TestTrustedOwner (ADR-0088): only the agent, SYSTEM and the Administrators own the pipe of the agent.
func TestTrustedOwner(t *testing.T) {
	for _, sid := range []string{ServiceSID(AgentService), SIDSystem, SIDAdministrators} {
		if !TrustedOwner(sid) {
			t.Errorf("%s is not trusted", sid)
		}
	}
	for _, sid := range []string{"S-1-5-21-1-2-3-1001", ServiceSID("WinPeer"), ""} {
		if TrustedOwner(sid) {
			t.Errorf("%q is trusted (a false agent)", sid)
		}
	}
}

// TestSDDL: the user who joined gets read and write of the data, not the generic rights (S-382: GENERIC_WRITE of a pipe
// has FILE_CREATE_PIPE_INSTANCE, a false agent with the trusted owner); a value that is not a SID can not add text to
// the SDDL.
func TestSDDL(t *testing.T) {
	s, err := SDDL("")
	if err != nil || s != "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)" {
		t.Fatalf("%q %v", s, err)
	}
	s, err = SDDL("S-1-5-21-1577544774-3896770975-606628282-1001")
	if err != nil || !strings.HasSuffix(s, "(A;;0x120083;;;S-1-5-21-1577544774-3896770975-606628282-1001)") {
		t.Fatalf("%q %v", s, err)
	}
	const fileCreatePipeInstance = 0x4 // FILE_APPEND_DATA on a file
	if ClientAccess&fileCreatePipeInstance != 0 || ClientAccess != 0x120083 {
		t.Errorf("ClientAccess %#x", ClientAccess)
	}
	for _, bad := range []string{"S-1-5-21)(A;;GA;;;WD", "WD", "S-1-", "1000", "S-1-5-x"} {
		if _, err := SDDL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestName: a pipe name stays; a path becomes the same pipe name each time.
func TestName(t *testing.T) {
	if Name(`\\.\pipe\magrathea-agent`) != `\\.\pipe\magrathea-agent` {
		t.Error("a pipe name changed")
	}
	a, b := Name("/run/magrathea-agent/agent.sock"), Name("/run/magrathea-agent/agent.sock")
	if a != b || !strings.HasPrefix(a, Prefix+"magrathea-") || a == Name("/tmp/other.sock") {
		t.Errorf("%s %s", a, b)
	}
}

// TestS399DialOrder (SR-2026-12-17): the client tries the pipe of the administrators first, then the usual pipe.
func TestS399DialOrder(t *testing.T) {
	got := dialOrder(`\\.\pipe\magrathea-agent`)
	want := []string{`\\.\pipe\magrathea-agent-admin`, `\\.\pipe\magrathea-agent`}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("dialOrder: %q, want %q", got, want)
	}
}
