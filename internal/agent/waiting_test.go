package agent

import (
	"path/filepath"
	"testing"
)

// TestStatusVerificationCode (DOCS-FLOWS-01, plan 67 B11): a waiting device shows the verification code of its join
// in the status, so that the user can tell it to the admin later; an active device does not. The status also has the
// fingerprint of the network (DOCS-FLOWS-02).
func TestStatusVerificationCode(t *testing.T) {
	dir := t.TempDir()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet})
	a.state = &State{DeviceID: "dev_1", DeviceName: "laptop", DeviceState: "quarantined",
		VerificationCode: "ABCD-EFGH", Fingerprint: "00112233"}
	if s := a.Status(); s.GetVerificationCode() != "ABCD-EFGH" || s.GetNetworkFingerprint() != "00112233" {
		t.Errorf("waiting: code %q, fingerprint %q", s.GetVerificationCode(), s.GetNetworkFingerprint())
	}
	a.state.DeviceState = "active"
	if s := a.Status(); s.GetVerificationCode() != "" {
		t.Errorf("active: code %q", s.GetVerificationCode())
	}
}
