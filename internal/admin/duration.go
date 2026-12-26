package admin

// The formats of a duration in the frontends (GUI review 0.54): one display format ("27 h", "2 days 3 h") and one
// input format that also accepts days ("30d"), as the duration flags of the CLI.

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// DurationText is a duration for a person: "40 s", "12 min", "1 h 30 min", "27 h", "2 days 3 h". Hours from 1 hour
// to 48 hours, then days and hours; the smaller unit only when it is not zero.
func DurationText(d time.Duration) string {
	if d < 0 {
		return "-" + DurationText(-d)
	}
	const day = 24 * time.Hour
	two := func(a int64, ua string, b int64, ub string) string {
		if b == 0 {
			return fmt.Sprintf("%d %s", a, ua)
		}
		return fmt.Sprintf("%d %s %d %s", a, ua, b, ub)
	}
	switch {
	case d >= 2*day:
		return two(int64(d/day), "days", int64(d%day/time.Hour), "h")
	case d >= time.Hour:
		return two(int64(d/time.Hour), "h", int64(d%time.Hour/time.Minute), "min")
	case d >= time.Minute:
		return fmt.Sprintf("%d min", int64(d/time.Minute))
	}
	return fmt.Sprintf("%d s", int64(d/time.Second))
}

// DurationInput is the value of a duration field: the Go format without zero units ("72h", "1h30m", "90s").
// time.ParseDuration and ParseDuration read it.
func DurationInput(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

var errDuration = errors.New("a duration such as 90m, 24h or 30d")

// ParseDuration reads a duration field: a Go duration ("24h", "90m"), days ("1d", "30d", "1d12h"), or the display
// format of DurationText ("2 days 3 h", "1 h 30 min"). A negative value, and a value above the maximum of a
// time.Duration (about 106751 days), is an error (S-568).
func ParseDuration(s string) (time.Duration, error) {
	s = strings.ToLower(strings.Join(strings.Fields(s), ""))
	for _, r := range []struct{ old, new string }{{"days", "d"}, {"day", "d"}, {"min", "m"}} {
		s = strings.ReplaceAll(s, r.old, r.new)
	}
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, errDuration
	}
	var days time.Duration
	if n, rest, ok := strings.Cut(s, "d"); ok {
		v, err := strconv.Atoi(n)
		if err != nil || v < 0 || int64(v) > math.MaxInt64/int64(24*time.Hour) || strings.Contains(rest, "d") {
			return 0, errDuration
		}
		days, s = time.Duration(v)*24*time.Hour, rest
		if s == "" {
			return days, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d > math.MaxInt64-days {
		return 0, errDuration
	}
	return days + d, nil
}
