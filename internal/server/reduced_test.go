package server

import (
	"encoding/json"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/spec"
)

// Claim: the reduced record the API returns follows the run schema when the
// run has a gate decision, and carries none of the decision's detail.
func TestTheReducedRecordWithAGateFollowsTheRunSchema(t *testing.T) {
	full := orchestrator.Record{SpecVersion: orchestrator.SpecVersion, RunID: "r-1", Status: orchestrator.StatusComplete,
		Release: orchestrator.Release{App: "orders-api", Env: "staging", Version: "1", Commit: "c"},
		Gate: &gate.Decision{Decision: gate.Fail, Mode: gate.Enforce, BlocksRelease: true, Reasons: []string{"a reason that names a flaw"},
			Blocking: []gate.Flaw{{Title: "secret title"}}}}
	raw, err := json.Marshal(decisionOnly(full))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if problems, err := spec.ValidateNamed("run", doc); err != nil || len(problems) > 0 {
		t.Errorf("the reduced record does not match spec/run.schema.json: %v %v", err, problems)
	}
	g := doc["gate"].(map[string]any)
	if g["decision"] != "fail" || g["blocks_release"] != true || len(g["blocking"].([]any)) != 0 || len(g["reasons"].([]any)) != 0 {
		t.Errorf("the reduced decision is wrong or carries detail: %v", g)
	}
}
