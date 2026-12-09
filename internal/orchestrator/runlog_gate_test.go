package orchestrator_test

import (
	"context"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// A gate that could not be evaluated says so in the log, as a warning, and
// logs no decision: there was none. Here the gate has no state directory.
func TestAGateThatCouldNotBeEvaluatedSaysSoInTheLog(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	r.orch.StateDir = ""
	log := r.logged()
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusError {
		t.Fatalf("a run whose gate could not be evaluated: status %s, want error", rec.Status)
	}
	got := lines(t, log)
	if len(got) == 0 {
		t.Fatal("nothing was logged")
	}
	last := got[len(got)-1]
	if last["event"] != "gate_not_evaluated" || last["level"] != "WARN" || last["run"] != rec.RunID {
		t.Errorf("the last line should warn that the gate was not evaluated, under the run's ID: %v", last)
	}
	for _, line := range got {
		if line["event"] == "gate_decided" {
			t.Errorf("a decision was logged for a gate that made none: %v", line)
		}
	}
}
