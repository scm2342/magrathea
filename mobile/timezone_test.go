package mobile

import (
	"testing"
	"time"
	_ "time/tzdata" // hermetic: the zones without the files of the host
)

// TestSetTimeZone: Go on Android has no local time zone (all times in UTC); the app gives the zone of the phone.
// An unknown zone keeps the current one.
func TestSetTimeZone(t *testing.T) {
	old := time.Local
	t.Cleanup(func() { time.Local = old })
	if err := SetTimeZone("Europe/Berlin"); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	if got := at.Local().Format("15:04"); got != "13:00" {
		t.Errorf("the local time: %s, want 13:00", got)
	}
	if err := SetTimeZone("Not/AZone"); err == nil {
		t.Error("an unknown zone is accepted")
	}
	if time.Local.String() != "Europe/Berlin" {
		t.Errorf("an unknown zone changed the zone: %s", time.Local)
	}
}
