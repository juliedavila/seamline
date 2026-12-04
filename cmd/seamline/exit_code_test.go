package main

import (
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: the exit codes are the documented ones. In enforce mode the gate
// decides; otherwise the run's status does, and 2 means partial only.
func TestExitCodes(t *testing.T) {
	enforce := func(d string) *gate.Decision { return &gate.Decision{Mode: gate.Enforce, Decision: d} }
	for _, c := range []struct {
		name   string
		status string
		d      *gate.Decision
		want   int
	}{
		{"enforce pass", orchestrator.StatusComplete, enforce(gate.Pass), 0},
		{"enforce fail", orchestrator.StatusComplete, enforce(gate.Fail), 3},
		{"enforce review", orchestrator.StatusComplete, enforce(gate.Review), 4},
		{"enforce error", orchestrator.StatusError, enforce(gate.Error), 1},
		{"enforce, partial run judged an error", orchestrator.StatusPartial, enforce(gate.Error), 1},
		{"warn mode, complete, would fail", orchestrator.StatusComplete, &gate.Decision{Mode: gate.Warn, Decision: gate.Fail}, 0},
		{"warn mode, partial", orchestrator.StatusPartial, &gate.Decision{Mode: gate.Warn, Decision: gate.Error}, 2},
		{"no gate, complete", orchestrator.StatusComplete, nil, 0},
		{"no gate, partial", orchestrator.StatusPartial, nil, 2},
		{"no gate, error", orchestrator.StatusError, nil, 1},
		{"no gate, running", orchestrator.StatusRunning, nil, 1},
	} {
		if got := exitCode(c.status, c.d); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
}
