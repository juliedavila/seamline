package orchestrator

import "time"

// ShortClock makes a profile's minute, and the grace period after it, short
// for one test, and returns the function that puts them back.
func ShortClock(m, g time.Duration) (restore func()) {
	oldMinute, oldGrace := minute, grace
	minute, grace = m, g
	return func() { minute, grace = oldMinute, oldGrace }
}
