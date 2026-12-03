package orchestrator_test

import (
	"context"
	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: a scan whose personas stop being able to sign in part-way is not
// a pass. The sign-in check runs again after the plugins, and a failure
// there makes the run an error.
func TestSessionsLostDuringTheScanAreAnError(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	r.script(t, "fake", `mkdir -p "$SEAMLINE_WORK/out"; echo '{}' > "$SEAMLINE_WORK/out/summary.json"`+"\n")
	// A sign-in check that passes the first time and fails the second, as
	// it would if the sessions were revoked while the plugins ran.
	marker := filepath.Join(t.TempDir(), "ran-once")
	check := filepath.Join(t.TempDir(), "canary.sh")
	body := "#!/bin/sh\n" + `mkdir -p "$SEAMLINE_WORK/out"` + "\n" +
		`if [ -e "` + marker + `" ]; then echo '{"problem":"admin was refused"}' > "$SEAMLINE_WORK/out/summary.json"; exit 1; fi` + "\n" +
		`touch "` + marker + `"; echo '{}' > "$SEAMLINE_WORK/out/summary.json"` + "\n"
	if err := os.WriteFile(check, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	r.orch.Registry.Canary = orchestrator.Plugin{Command: []string{check}, ReadOnly: true}

	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Canary == nil || rec.Canary.Status != orchestrator.StatusComplete || len(rec.Plugins) != 1 || rec.Plugins[0].Status != orchestrator.StatusComplete {
		t.Fatalf("the first check and the plugin should have passed: %+v %+v", rec.Canary, rec.Plugins)
	}
	if rec.CanaryAfter == nil || rec.CanaryAfter.Status != orchestrator.StatusError {
		t.Fatalf("second sign-in check: %+v", rec.CanaryAfter)
	}
	if rec.Status != orchestrator.StatusError || !strings.Contains(rec.Problem, "could no longer sign in") {
		t.Fatalf("status %s, problem %q", rec.Status, rec.Problem)
	}
	if rec.Gate.Decision != gate.Error || !rec.Gate.BlocksRelease {
		t.Fatalf("gate: %+v", rec.Gate)
	}
}
