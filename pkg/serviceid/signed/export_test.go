package signed

import "time"

// SetNow sets the clock of v (tests).
func SetNow(v *Verifier, now func() time.Time) { v.now = now }

// ReplayLen returns the number of entries of the replay cache (tests).
func ReplayLen(v *Verifier) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.replay)
}
