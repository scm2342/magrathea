package main

// The duration flags of all commands (plan 67 B22, CLI-17): one format for the value and for the default in the help.

import (
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// parseDays parses "30d" or a Go duration ("720h").
func parseDays(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%q: a number of days", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// durationValue is a duration flag that also accepts days ("30d"), the same as the flags of the idle limits and of
// the unmanaged devices (parseDays). Its default prints short: 24h, 90m, 365d.
type durationValue time.Duration

func (d *durationValue) Set(s string) error {
	v, err := parseDays(s)
	if err != nil {
		return errors.New("a duration such as 90m, 24h or 30d")
	}
	*d = durationValue(v)
	return nil
}

func (d *durationValue) String() string { return shortDuration(time.Duration(*d)) }

// shortDuration prints d without zero units: 24h, 1h30m, 90s; whole days from 2 days: 7d.
func shortDuration(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= 2*day && d%day == 0 {
		return fmt.Sprintf("%dd", d/day)
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// durationFlag is fs.Duration with durationValue: the value can also be days. The help names the type duration.
func durationFlag(fs *flag.FlagSet, name string, value time.Duration, usage string) *time.Duration {
	d := value
	if !strings.Contains(usage, "`") {
		usage += "; a `duration` such as 24h or 30d"
	}
	fs.Var((*durationValue)(&d), name, usage)
	return &d
}
