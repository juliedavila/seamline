package orchestrator_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: at startup every run that was cut off is recorded as an error and
// reported to the sinks, and finished runs are left alone.
func TestInterruptedRunsAreClosedAtStartup(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5})
	events, _ := r.withSinks(t, 200, false)
	done, err := r.orch.Run(context.Background(), r.rel)
	if err != nil || done.Status != orchestrator.StatusComplete {
		t.Fatalf("%s %v", done.Status, err)
	}
	sent := len(*events)

	cut, _ := orchestrator.NewRunID()
	dir := filepath.Join(r.out, cut)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(orchestrator.Record{RunID: cut, Status: orchestrator.StatusRunning, Release: r.rel})
	if err := os.WriteFile(filepath.Join(dir, "run.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.jsonl"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	closed, err := r.orch.RecoverInterrupted(context.Background())
	if err != nil || len(closed) != 1 || closed[0] != cut {
		t.Fatalf("closed %v, %v", closed, err)
	}
	var rec orchestrator.Record
	raw, _ = os.ReadFile(filepath.Join(dir, "run.json"))
	if json.Unmarshal(raw, &rec) != nil || rec.Status != orchestrator.StatusError || rec.Problem != orchestrator.Interrupted || rec.Finished.IsZero() {
		t.Fatalf("record %s", raw)
	}
	if len(*events) != sent+1 {
		t.Fatalf("the sinks heard %d new event(s), want 1", len(*events)-sent)
	}
	// A second pass finds nothing left to close.
	if again, _ := r.orch.RecoverInterrupted(context.Background()); len(again) != 0 {
		t.Fatalf("closed again: %v", again)
	}
}
