package admin

import (
	"testing"
	"time"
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
