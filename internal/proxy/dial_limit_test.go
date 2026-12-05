package proxy

import (
	"testing"
	"time"
)

// Claim: the proxy gives up on a connection that is not made, within a
// time a job can live with.
func TestConnectingToATargetHasATimeLimit(t *testing.T) {
	if dialLimit < time.Second || dialLimit > time.Minute {
		t.Fatalf("the proxy waits %s to connect", dialLimit)
	}
}
