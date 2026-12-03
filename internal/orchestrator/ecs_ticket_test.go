package orchestrator_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: on ECS the ticket is never in the task's overrides, which
// CloudTrail records and DescribeTasks shows to anyone with read access.
// The plugin still gets it.
func TestECSOverridesNeverCarryTheTicket(t *testing.T) {
	r := newECSRig(t, `case "$SEAMLINE_PROXY" in *:slt1.*@*) ;; *) echo "no ticket in SEAMLINE_PROXY" >&2; exit 1;; esac
`+writeSummary)
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil || rec.Status != orchestrator.StatusComplete {
		log, _ := os.ReadFile(filepath.Join(r.state, "task.log"))
		t.Fatalf("status %s, problem %q, %v\n%s", rec.Status, rec.Problem, err, log)
	}
	overrides, err := os.ReadFile(filepath.Join(r.state, "overrides.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(overrides), "slt1.") || strings.Contains(string(overrides), `"SEAMLINE_PROXY"`) {
		t.Fatalf("the overrides carry the ticket:\n%s", overrides)
	}
	calls, _ := os.ReadFile(filepath.Join(r.state, "calls.log"))
	if strings.Contains(string(calls), "slt1.") {
		t.Fatalf("the ticket is on an AWS CLI command line:\n%s", calls)
	}
}
