package admin

import (
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestParseLimitReadsLimitText checks that each text of LimitText is a valid input of ParseLimit: the web GUI fills
// the fields of the limits with LimitText ("30 days"), and the form must accept its own values.
func TestParseLimitReadsLimitText(t *testing.T) {
	for _, ms := range []int64{-1, 0, (30 * 24 * time.Hour).Milliseconds(), (180 * 24 * time.Hour).Milliseconds(),
		(24 * time.Hour).Milliseconds(), (36 * time.Hour).Milliseconds()} {
		text := LimitText(ms)
		got, err := ParseLimit(text, true)
		if err != nil || got != ms {
			t.Errorf("ParseLimit(%q) = %d, %v; want %d", text, got, err, ms)
		}
	}
	for in, want := range map[string]int64{"30d": (30 * 24 * time.Hour).Milliseconds(),
		"720h": (720 * time.Hour).Milliseconds(), "2 days 3 h": (51 * time.Hour).Milliseconds()} {
		if got, err := ParseLimit(in, false); err != nil || got != want {
			t.Errorf("ParseLimit(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
}

// TestIdleTextWarningTime: the lists warn as the device does, min(14 days, limit/4) before the due time (S-561), also
// for a long limit: a limit of 48 hours warns 12 hours before, not 14 days before.
func TestIdleTextWarningTime(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	d := &apiv1.Device{Owner: "alice", ConfirmLimitMs: (48 * time.Hour).Milliseconds(),
		ConfirmDueMs: now.Add(20 * time.Hour).UnixMilli()}
	if got := IdleText(d, now); got != "" {
		t.Errorf("20 hours before the due time of a limit of 48 hours: %q, want no warning", got)
	}
	d.ConfirmDueMs = now.Add(10 * time.Hour).UnixMilli()
	if got := IdleText(d, now); got == "" {
		t.Error("10 hours before the due time of a limit of 48 hours: no warning")
	}
	d.ConfirmLimitMs, d.ConfirmDueMs = (180 * 24 * time.Hour).Milliseconds(), now.Add(13*24*time.Hour).UnixMilli()
	if got := IdleText(d, now); got == "" {
		t.Error("13 days before the due time of a limit of 180 days: no warning")
	}
}
