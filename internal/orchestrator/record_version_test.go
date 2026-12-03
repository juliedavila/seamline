package orchestrator_test

import (
	"context"
	"testing"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: a run record says which harness produced it and which plugin
// build ran, so past results can be traced when a detection flaw is fixed.
func TestTheRecordNamesTheHarnessAndThePluginBuild(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	p := r.orch.Registry.Plugins["persona-swap"]
	p.Image = "ghcr.io/example/persona-swap@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	r.orch.Registry.Plugins["persona-swap"] = p
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Harness == "" || rec.Harness != orchestrator.HarnessVersion() {
		t.Errorf("harness version %q", rec.Harness)
	}
	if len(rec.Plugins) != 1 || rec.Plugins[0].Image != p.Image {
		t.Errorf("plugin build: %+v", rec.Plugins)
	}
}
