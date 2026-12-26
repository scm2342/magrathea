package admin

import (
	"fmt"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// IdleText is the state of the limits of a device for the lists (release 0.28): the refusal ("idle: …"), or the date
// of a confirmation that is due within the warning time (min(14 days, limit/4)); empty: nothing to do.
func IdleText(d *apiv1.Device, now time.Time) string {
	if r := d.GetIdleReason(); r != "" {
		return r
	}
	due := d.GetConfirmDueMs()
	if due <= 0 {
		return ""
	}
	// Plan 68 §4.5: a short limit warns from 1/4 of the limit before the due time, with the time of day.
	if limit := time.Duration(d.GetConfirmLimitMs()) * time.Millisecond; ShortLimitDevice(d) {
		if now.Add(statemodel.WarningTime(limit)).UnixMilli() >= due {
			return "confirmation due at " + devclient.AccessTime(due, now)
		}
		return ""
	}
	warn := statemodel.IdleWarning // a device of an older node without the limit: 14 days
	if limit := time.Duration(d.GetConfirmLimitMs()) * time.Millisecond; limit > 0 {
		warn = statemodel.WarningTime(limit) // as the device warns (S-561)
	}
	if now.Add(warn).UnixMilli() >= due {
		return "confirmation due on " + time.UnixMilli(due).In(now.Location()).Format("2006-01-02")
	}
	return ""
}

// ShortLimitDevice reports whether d is a user device with a confirmation limit of 24 hours or shorter (plan 68).
func ShortLimitDevice(d *apiv1.Device) bool {
	limit := time.Duration(d.GetConfirmLimitMs()) * time.Millisecond
	return !strings.HasPrefix(d.GetOwner(), "profile:") && d.GetOwner() != "" && limit > 0 &&
		limit <= statemodel.ShortLimit
}

// ParseLimit reads a value of a limit (release 0.28): off (0), inherit (-1; only under the network), or a duration
// (30d, 720h, "30 days").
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
	// ParseDuration reads days (30d), Go durations (720h) and the text of LimitText ("30 days"), which the web GUI
	// puts into the fields of the limits.
	d, err := ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q: a duration (for example 30d), off or inherit", s)
	}
	return d.Milliseconds(), nil
}

// LimitText is a value of a layer: inherit, off, or the duration ("30 days", "8 h"; plan 68 §4.5, USE-09).
func LimitText(ms int64) string {
	switch {
	case ms < 0:
		return "inherit"
	case ms == 0:
		return "off"
	}
	return DurationText(time.Duration(ms) * time.Millisecond)
}

// EffectiveLimitsText is the effective limits of the user devices of a user with their layers (plan 68 §5, USE-14):
// "idle 30 days (network), confirmation 8 h (group:contractors, the shortest of 2 groups)". "": none (a removed user).
func EffectiveLimitsText(u *apiv1.User) string {
	if u.GetEffectiveConfirmLayer() == "" {
		return ""
	}
	confirm := u.GetEffectiveConfirmLayer()
	if n := u.GetConfirmGroups(); n > 1 && strings.HasPrefix(confirm, "group:") {
		confirm += fmt.Sprintf(", the shortest of %d groups", n)
	}
	return fmt.Sprintf("idle %s (%s), confirmation %s (%s)", LimitText(u.GetEffectiveIdleMs()),
		u.GetEffectiveIdleLayer(), LimitText(u.GetEffectiveConfirmMs()), confirm)
}

// EffectiveLimitsShort is EffectiveLimitsText without the layers, for a column of a list: "idle 30 days, confirmation
// 8 h"; "": none.
func EffectiveLimitsShort(u *apiv1.User) string {
	if u.GetEffectiveConfirmLayer() == "" {
		return ""
	}
	return "idle " + LimitText(u.GetEffectiveIdleMs()) + ", confirmation " + LimitText(u.GetEffectiveConfirmMs())
}

// GroupLimitsText is the limits of the group layer of a group: "idle 60 days, confirmation 8 h"; "": no value.
func GroupLimitsText(g *apiv1.Group) string {
	var parts []string
	if g.GetIdleMs() >= 0 {
		parts = append(parts, "idle "+LimitText(g.GetIdleMs()))
	}
	if g.GetConfirmMs() >= 0 {
		parts = append(parts, "confirmation "+LimitText(g.GetConfirmMs()))
	}
	return strings.Join(parts, ", ")
}
