package orchestrator_test

import (
	"strings"
	"testing"
)

// Claim: a profile whose plugins run together cannot include one that sends
// writes. A write landing while another plugin compares two answers would
// spoil that plugin's evidence.
func TestPluginsThatWriteDoNotRunBesideOthers(t *testing.T) {
	validate := func(parallel int, writes string) error {
		r := newRig(t, "pw-admin-0001")
		pl := r.orch.Registry.Plugins["persona-swap"]
		pl.Env = map[string]string{"SEAMLINE_PERSONA_SWAP_WRITES": writes}
		r.orch.Registry.Plugins["persona-swap"] = pl
		app := r.orch.Registry.Apps["orders-api"]
		p := app.Profiles["release-deep"]
		p.Parallel = parallel
		app.Profiles["release-deep"] = p
		r.orch.Registry.Apps["orders-api"] = app
		return r.orch.Registry.Validate()
	}
	if err := validate(2, "1"); err == nil || !strings.Contains(err.Error(), "one at a time") {
		t.Errorf("writes beside another plugin were accepted: %v", err)
	}
	if err := validate(1, "1"); err != nil {
		t.Errorf("writes one at a time were refused: %v", err)
	}
	if err := validate(2, "0"); err != nil {
		t.Errorf("no writes, run together, was refused: %v", err)
	}
}
