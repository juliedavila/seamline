package orchestrator_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: a run that ended as an error records no first sighting. Its
// findings cannot be trusted, so the next good scan is the one that reports
// each flaw as new.
func TestARunThatEndedAsAnErrorRecordsNoFirstSighting(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	// A sign-in check that passes the first time and fails the second: the
	// plugin runs and reports its findings, and then the run is an error.
	marker := filepath.Join(t.TempDir(), "ran-once")
	check := filepath.Join(t.TempDir(), "canary.sh")
	body := "#!/bin/sh\n" + `mkdir -p "$SEAMLINE_WORK/out"` + "\n" +
		`if [ -e "` + marker + `" ]; then echo '{"problem":"admin was refused"}' > "$SEAMLINE_WORK/out/summary.json"; exit 1; fi` + "\n" +
		`touch "` + marker + `"; echo '{}' > "$SEAMLINE_WORK/out/summary.json"` + "\n"
	if err := os.WriteFile(check, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	real := r.orch.Registry.Canary
	r.orch.Registry.Canary = orchestrator.Plugin{Command: []string{check}, ReadOnly: true}

	failed, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if failed.Status != orchestrator.StatusError || failed.Gate == nil || len(failed.Gate.Blocking)+len(failed.Gate.Warnings) == 0 {
		t.Fatalf("the run should be an error that still judged its findings: status %s, gate %+v", failed.Status, failed.Gate)
	}
	known, err := (gate.Store{Dir: r.orch.StateDir}).Known("orders-api", "qa")
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 0 {
		t.Fatalf("a run that ended as an error recorded %d first sighting(s): %+v", len(known), known)
	}

	// The next scan, a good one, is where each flaw is first seen.
	r.orch.Registry.Canary = real
	good, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if len(good.Gate.Blocking) == 0 {
		t.Fatalf("the good scan should block: %+v", good.Gate)
	}
	for _, fl := range good.Gate.Blocking {
		if !fl.New || fl.FirstSeen.RunID != good.RunID {
			t.Errorf("good scan: %q new=%v first seen %q, want this scan %q", fl.Title, fl.New, fl.FirstSeen.RunID, good.RunID)
		}
	}
}
