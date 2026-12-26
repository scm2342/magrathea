package admin

import (
	"testing"
	"time"
)

// TestDurationText (GUI review 0.54, R2 M15, R4 M8): one display format for a duration in the frontends, no
// "24h0m0s" or "1h0m".
func TestDurationText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                             "0 s",
		40 * time.Second:              "40 s",
		90 * time.Second:              "1 min",
		12 * time.Minute:              "12 min",
		time.Hour:                     "1 h",
		90 * time.Minute:              "1 h 30 min",
		24 * time.Hour:                "24 h",
		27 * time.Hour:                "27 h",
		48 * time.Hour:                "2 days",
		51*time.Hour + 20*time.Minute: "2 days 3 h",
		30 * 24 * time.Hour:           "30 days",
		-time.Hour:                    "-1 h",
	} {
		if got := DurationText(d); got != want {
			t.Errorf("DurationText(%v) = %q, want %q", d, got, want)
		}
	}
}

// TestDurationInput: the value of a duration field is short, and ParseDuration reads it again.
func TestDurationInput(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", 90 * time.Second: "1m30s", time.Hour: "1h", 90 * time.Minute: "1h30m", 72 * time.Hour: "72h",
	} {
		if got := DurationInput(d); got != want {
			t.Errorf("DurationInput(%v) = %q, want %q", d, got, want)
		}
		if back, err := ParseDuration(want); err != nil || back != d {
			t.Errorf("ParseDuration(%q) = %v, %v", want, back, err)
		}
	}
}

// TestParseDuration: a duration field accepts days ("1d", "30d") and the display format, as the duration flags of
// the CLI.
func TestParseDuration(t *testing.T) {
	for s, want := range map[string]time.Duration{
		"1d": 24 * time.Hour, "30d": 30 * 24 * time.Hour, "1d12h": 36 * time.Hour, " 24h ": 24 * time.Hour,
		"90m": 90 * time.Minute, "2 days 3 h": 51 * time.Hour, "1 day": 24 * time.Hour, "1 h 30 min": 90 * time.Minute,
		"40 s": 40 * time.Second,
	} {
		if got, err := ParseDuration(s); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", s, got, err, want)
		}
	}
	for _, s := range []string{"", "d", "-1d", "1x", "1.5d", "1dd"} {
		if _, err := ParseDuration(s); err == nil {
			t.Errorf("ParseDuration(%q) has no error", s)
		}
	}
}

// TestParseDurationOverflow (S-568, SR-2026-12-26): a value that does not fit into a time.Duration is an error, not a
// negative or a short duration.
func TestParseDurationOverflow(t *testing.T) {
	for _, s := range []string{"106752d", "106751d24h", "213504d", "213505d", "9999999999999999999d", "106751d2562047h"} {
		if d, err := ParseDuration(s); err == nil {
			t.Errorf("ParseDuration(%q) = %v without an error", s, d)
		}
	}
	if _, err := ParseLimit("213505d", true); err == nil {
		t.Error("ParseLimit(213505d) without an error")
	}
	if d, err := ParseDuration("106751d"); err != nil || d != 106751*24*time.Hour {
		t.Errorf("ParseDuration(106751d) = %v, %v", d, err)
	}
}

// FuzzParseDuration (S-568): ParseDuration never returns a negative duration without an error, and it reads the value
// of DurationInput again.
func FuzzParseDuration(f *testing.F) {
	for _, s := range []string{"1d", "30d", "1d12h", "2 days 3 h", "1 h 30 min", "40 s", "106751d", "106752d", "-1d",
		"9223372036854775807ns", "1d2562047h"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := ParseDuration(s)
		if err != nil {
			return
		}
		if d < 0 {
			t.Fatalf("ParseDuration(%q) = %v", s, d)
		}
		if back, err := ParseDuration(DurationInput(d)); err != nil || back != d {
			t.Fatalf("ParseDuration(DurationInput(%v)) = %v, %v", d, back, err)
		}
	})
}
