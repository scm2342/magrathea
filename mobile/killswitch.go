package mobile

import "strings"

// The kill switch of Android (release 0.34): "Always-on VPN" and "Block connections without VPN" are settings of
// Android for each VPN app. The app can not set them (only an EMM can); it can read them only while its VPN runs
// (VpnService.isAlwaysOn and isLockdownEnabled). The settings stay after "Clear storage" and after "Forget network";
// only an uninstall removes them.

const (
	switchAlwaysOn = `"Always-on VPN"`
	switchBlock    = `"Block connections without VPN"`
)

// KillSwitchNotice returns the hint about the kill switch of Android for the tab Home; empty: none. wanted: the exit
// offer wants the kill switch (kill_switch of VPNConfig). running: the VPN runs. known: the app read the switches
// (alwaysOn, block): live while the VPN runs, else the values of the last connection.
func KillSwitchNotice(wanted, running, known, alwaysOn, block bool) string {
	if running {
		if !wanted {
			return ""
		}
		var off []string
		if !known || !alwaysOn {
			off = append(off, switchAlwaysOn)
		}
		if !known || !block {
			off = append(off, switchBlock)
		}
		if len(off) == 0 {
			return ""
		}
		return "This network wants all traffic through the exit node. Turn on " + strings.Join(off, " and ") +
			" for Magrathea in the VPN settings of Android."
	}
	if known && block {
		return switchBlock + " was on at the last connection: other apps have no internet while Magrathea is " +
			"disconnected. To change it: the VPN settings of Android."
	}
	return ""
}

// DisconnectNotice returns the question before "Disconnect" and the note of "Forget network" when block (the
// setting "Block connections without VPN") is on; empty: none.
func DisconnectNotice(block bool) string {
	if !block {
		return ""
	}
	return switchBlock + " is on for Magrathea in Android: without the VPN, other apps have no internet. It stays " +
		"on after \"Forget network\" and after \"Clear storage\"; turn it off in the VPN settings of Android."
}
