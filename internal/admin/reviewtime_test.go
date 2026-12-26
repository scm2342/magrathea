package admin

import (
	"testing"
	"time"
)

// TestLocalReviewTimes (the gallery review M7): the UTC times of a review in the local time of the GUI and the TUI.
func TestLocalReviewTimes(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	in := "3 devices of 2 users are over this limit: their network access ends at 2026-12-26 23:30 UTC unless the " +
		"users log in; not a time: 2026-12-26 at 9"
	want := "3 devices of 2 users are over this limit: their network access ends at 2026-12-27 00:30 unless the " +
		"users log in; not a time: 2026-12-26 at 9"
	if got := LocalReviewTimes(in, loc); got != want {
		t.Errorf("got %q", got)
	}
}
