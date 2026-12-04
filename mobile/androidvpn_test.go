package mobile

import "testing"

// TestSetKillSwitch (release 0.35, plan 28, question 311): the app gives the switches of Android to the core; the agent
// options report them; nothing before the first read.
func TestSetKillSwitch(t *testing.T) {
	c := NewCore(t.TempDir(), newFakePlatform(t))
	if v := c.options().AndroidVpn(); v != nil {
		t.Errorf("before the read: %v", v)
	}
	c.SetKillSwitch(true, false)
	if v := c.options().AndroidVpn(); !v.GetAlwaysOn() || v.GetLockdown() {
		t.Errorf("got %v", v)
	}
	c.SetKillSwitch(true, true)
	if v := c.options().AndroidVpn(); !v.GetAlwaysOn() || !v.GetLockdown() {
		t.Errorf("got %v", v)
	}
}
