package gate

import "testing"

// Claim: no suppression applies for more than 180 days. It applies through
// the end of its expiry date, so the cap is measured to there.
func TestASuppressionCannotOutrunItsCap(t *testing.T) {
	f := high("aaaaaaaaaaaaaaaa", "k1")
	sup := func(expires string) Policy {
		return Policy{Mode: Enforce, Suppressions: []Suppression{{Fingerprint: f.Fingerprint, Reason: "fix scheduled", ApprovedBy: "security-lead", Expires: expires}}}
	}
	// now is 2026-06-01 12:00 UTC; 180 days later is 2026-11-28 12:00.
	if d := Evaluate(sup("2026-11-27"), in(f)); d.Decision != Pass || len(d.Suppressed) != 1 {
		t.Fatalf("inside the cap: %+v", d)
	}
	// Through the end of 2026-11-28 would be 180 days and 12 hours.
	if d := Evaluate(sup("2026-11-28"), in(f)); d.Decision != Fail || len(d.ExpiredSuppressions) != 1 {
		t.Fatalf("half a day over the cap: %+v", d)
	}
}
