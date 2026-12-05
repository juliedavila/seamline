package orchestrator_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Claim: a release that brings its own run ID is refused when the ID is
// malformed, and nothing is written for it. The ID names the run directory,
// so one such as "../x" would otherwise put a run outside the output
// directory.
func TestAReleaseWithAMalformedRunIDWritesNothing(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	for _, id := range []string{"../x", "x", "r20260101t000000-000000000000/../../x"} {
		rel := r.rel
		rel.RunID = id
		if _, err := r.orch.Run(context.Background(), rel); err == nil {
			t.Errorf("run ID %q: the run started", id)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(r.out), "x")); !os.IsNotExist(err) {
		t.Errorf("a malformed run ID wrote outside the output directory: %v", err)
	}
	if entries, _ := os.ReadDir(r.out); len(entries) != 0 {
		t.Errorf("a refused release left %d entries in the output directory", len(entries))
	}
	if r.idp.Logins() != 0 {
		t.Error("a refused release still signed in")
	}
}
