package gui

import (
	"testing"
	"time"
)

// TestDurationFormats (GUI review 0.54, R1 L2, R2 M15, R3 L4, R4 M8): one display format for a duration on each
// page ("27 h", "2 days 3 h"), and the value of a duration field without zero units ("72h", not "72h0m0s").
func TestDurationFormats(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Hour: "1 h", 2 * time.Hour: "2 h", 27 * time.Hour: "27 h",
		51 * time.Hour: "2 days 3 h", 12 * time.Minute: "12 min", -time.Second: "expired"} {
		if got := short(d); got != want {
			t.Errorf("short(%v) = %q, want %q", d, got, want)
		}
	}
	ms := funcs["ms"].(func(int64) string)
	if got := ms((72 * time.Hour).Milliseconds()); got != "72h" {
		t.Errorf("ms(72h) = %q", got)
	}
	dur := funcs["dur"].(func(int64) string)
	if got := dur((24 * time.Hour).Milliseconds()); got != "24 h" {
		t.Errorf("dur(24h) = %q", got)
	}
}
