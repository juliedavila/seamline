package orchestrator_test

import (
	"context"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
)

// Claim: scanning is what records a first sighting. A flaw found by one
// scan is marked known, and points at that scan, in the next.
func TestTheSecondScanKnowsWhatTheFirstFound(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	first, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if first.Gate == nil || len(first.Gate.Blocking) == 0 {
		t.Fatalf("the first scan should block: %+v", first.Gate)
	}
	for _, fl := range first.Gate.Blocking {
		if !fl.New || fl.FirstSeen.RunID != first.RunID {
			t.Errorf("first scan: %q new=%v first seen %q", fl.Title, fl.New, fl.FirstSeen.RunID)
		}
	}
	second, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Gate.Blocking) != len(first.Gate.Blocking) {
		t.Fatalf("blocking: %d then %d", len(first.Gate.Blocking), len(second.Gate.Blocking))
	}
	for _, fl := range second.Gate.Blocking {
		if fl.New || fl.FirstSeen.RunID != first.RunID {
			t.Errorf("second scan: %q new=%v first seen %q, want the first scan %q", fl.Title, fl.New, fl.FirstSeen.RunID, first.RunID)
		}
	}
}
