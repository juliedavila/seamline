package orchestrator_test

import (
	"encoding/json"
	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: no registry setting turns a scan that stopped early into a pass.
// The allow_partial setting that once did is refused, not ignored.
func TestARegistryCannotAllowPartialScans(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	raw, _ := json.Marshal(r.orch.Registry)
	with := strings.Replace(string(raw), `"mode":"enforce"`, `"mode":"enforce","allow_partial":true`, 1)
	if with == string(raw) {
		t.Fatal("the test did not add the setting")
	}
	file := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(file, []byte(with), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := orchestrator.LoadRegistry(file); err == nil || !strings.Contains(err.Error(), "allow_partial") {
		t.Fatalf("a registry with allow_partial loaded: %v", err)
	}
}
