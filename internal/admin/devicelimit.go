package admin

import (
	"errors"
	"fmt"
	"strconv"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// ParseDeviceLimit reads the limit of the devices of a user (plan 70 §10a): a number from 1, off (no limit, 0), or
// with inherit also "inherit" and the empty text (-1: the network default).
func ParseDeviceLimit(s string, inherit bool) (int64, error) {
	switch {
	case s == "off":
		return 0, nil
	case inherit && (s == "inherit" || s == ""):
		return -1, nil
	case s == "inherit":
		return 0, errors.New("inherit: only for a user; the network default is a number or off")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%q: a number of devices (for example 20), off (no limit) or, for a user, inherit", s)
	}
	return n, nil
}

// DeviceLimitText is a value of the device limit: a number, off or inherit.
func DeviceLimitText(n int64) string {
	switch {
	case n < 0:
		return "inherit"
	case n == 0:
		return "off"
	}
	return strconv.FormatInt(n, 10)
}

// DeviceLimitWait is the text at a device limit that does not apply yet (S-612).
const DeviceLimitWait = "waits until all server nodes have release 0.57 or later"

// NetworkDeviceLimitText is the network default for the views: the value, and whether it waits for its gate.
func NetworkDeviceLimitText(r *apiv1.ListNodesResponse) string {
	t := DeviceLimitText(r.GetDeviceLimit())
	if r.GetDeviceLimit() > 0 && r.GetDeviceLimitWaits() {
		t += " (" + DeviceLimitWait + ")"
	}
	return t
}

// UserDevicesText is the number of the devices of a user and the limit for the lists: "3 of 20", or "3" without a
// limit; "" for a removed user. "(waits)": the limit does not apply yet.
func UserDevicesText(u *apiv1.User) string {
	if u.GetRemovedMs() > 0 {
		return ""
	}
	if u.GetDeviceLimit() == 0 {
		return strconv.FormatInt(u.GetDeviceCount(), 10)
	}
	t := fmt.Sprintf("%d of %d", u.GetDeviceCount(), u.GetDeviceLimit())
	if u.GetDeviceLimitWaits() {
		t += " (waits)"
	}
	return t
}

// DeviceLimitNotice is the notice for the user on the own pages from 80 % of the limit; "": none, also when no server
// node refuses a device yet.
func DeviceLimitNotice(w *apiv1.WhoAmIResponse) string {
	n, limit := w.GetDeviceCount(), w.GetDeviceLimit()
	switch {
	case limit <= 0 || n*5 < limit*4 || w.GetDeviceLimitWaits():
		return ""
	case n >= limit:
		return fmt.Sprintf("You have %d devices, and your limit is %d: a new device is refused. Use \"Forget "+
			"network\" on a device that you do not need, or ask an admin to revoke one or to set a higher limit.", n, limit)
	}
	return fmt.Sprintf("You have %d of %d permitted devices. Use \"Forget network\" on a device that you do not "+
		"need, or ask an admin to revoke one.", n, limit)
}
