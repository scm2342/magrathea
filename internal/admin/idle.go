package admin

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// IdleText is the state of the limits of a device for the lists (release 0.28): the refusal ("idle: …"), or the date
// of a confirmation that is due in 14 days; empty: nothing to do.
func IdleText(d *apiv1.Device, now time.Time) string {
	if r := d.GetIdleReason(); r != "" {
		return r
	}
	if due := d.GetConfirmDueMs(); due > 0 && now.Add(statemodel.IdleWarning).UnixMilli() >= due {
		return "confirmation due on " + time.UnixMilli(due).Local().Format("2006-01-02")
	}
	return ""
}

// ParseLimit reads a value of a limit (release 0.28): off (0), inherit (-1; only under the network), or a duration
// (30d, 720h).
func ParseLimit(s string, inherit bool) (int64, error) {
	switch s = strings.TrimSpace(s); s {
	case "off":
		return 0, nil
	case "inherit", "":
		if inherit {
			return -1, nil
		}
		return 0, fmt.Errorf("%q: a duration (for example 30d) or off", s)
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("%q: a number of days", s)
		}
		return (time.Duration(days) * 24 * time.Hour).Milliseconds(), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q: a duration (for example 30d), off or inherit", s)
	}
	return d.Milliseconds(), nil
}

// LimitText is a value of a layer: inherit, off, or the days.
func LimitText(ms int64) string {
	if ms < 0 {
		return "inherit"
	}
	return statemodel.Days(time.Duration(ms) * time.Millisecond)
}
