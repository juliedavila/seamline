package gate

import (
	"testing"
)

// Claim: only a scan that can be trusted sets the baseline.
func TestAnUntrustedScanIsNeverAccepted(t *testing.T) {
	for _, status := range []string{"error", "partial", ""} {
		i := in()
		i.RunStatus = status
		if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Error || d.Intent.Accepted {
			t.Errorf("run status %q: %+v", status, d)
		}
	}
}
