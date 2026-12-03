package orchestrator_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: one failed status poll does not end a run, and a run the runner
// gives up on never leaves its task running.
func TestECSRunnerSurvivesAFailedPollAndStopsWhatItAbandons(t *testing.T) {
	r := newECSRig(t, writeSummary)
	t.Setenv("FAKE_AWS_DESCRIBE_FAIL", "2")
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil || rec.Status != orchestrator.StatusComplete {
		t.Fatalf("two failed polls: status %s, problem %q, %v", rec.Status, rec.Problem, err)
	}

	r = newECSRig(t, writeSummary)
	t.Setenv("FAKE_AWS_DESCRIBE_FAIL", "always")
	rec, err = r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(filepath.Join(r.state, "calls.log"))
	if rec.Status != orchestrator.StatusError || !strings.Contains(string(calls), "ecs stop-task") {
		t.Fatalf("status %s; calls:\n%s", rec.Status, calls)
	}
}
