package orchestrator_test

import (
	"context"
	"encoding/json"
	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/gate"
	"os"
	"testing"
)

// Claim: declaring that nobody may call the admin operation does not make
// its seeded flaw disappear into a pass. Persona-swap has to skip an
// operation no persona can reach, so the gate holds the release for review.
func TestDeclaringNobodyDoesNotSilenceAFinding(t *testing.T) {
	for name, tc := range map[string]struct {
		value any
		want  string
	}{
		"an empty list":     {[]string{}, gate.Review},
		"an unknown name":   {[]string{"ghost"}, gate.Review},
		"a malformed value": {"*", gate.Error},
	} {
		r := newRig(t, "pw-admin-0001")
		// Severity 5 blocks nothing here, so only the declaration decides.
		r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5})
		var doc map[string]any
		if err := json.Unmarshal(demoapi.OpenAPI(), &doc); err != nil {
			t.Fatal(err)
		}
		doc["paths"].(map[string]any)["/admin/users"].(map[string]any)["get"].(map[string]any)["x-seamline-allowed-personas"] = tc.value
		raw, _ := json.Marshal(doc)
		if err := os.WriteFile(r.rel.OpenAPIFile, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		rec, err := r.orch.Run(context.Background(), r.rel)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Gate.Decision != tc.want || !rec.Gate.BlocksRelease || rec.Gate.Intent.Accepted {
			t.Errorf("%s: decision %s, intent %+v, reasons %v", name, rec.Gate.Decision, rec.Gate.Intent, rec.Gate.Reasons)
		}
	}
}
