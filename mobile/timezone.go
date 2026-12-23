package mobile

import "time"

// SetTimeZone sets the local time zone of the Go core to the zone of the phone (an IANA ID, for example
// Europe/Berlin): Go on Android has no local time zone and shows all times in UTC. An unknown zone keeps the
// current one. The app calls it at the start.
func SetTimeZone(id string) error {
	loc, err := time.LoadLocation(id)
	if err != nil {
		return err
	}
	time.Local = loc
	return nil
}
