package orchestrator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: a finding with two fields that differ only in case is refused
// when the plugin hands it in, so no later reader can see a different
// finding from the one that was validated.
func TestAFindingWithCaseCollidingFieldsIsRefused(t *testing.T) {
	raw, err := os.ReadFile("../../spec/examples/finding.json")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(strings.Fields(string(raw)), " ")
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	evil := strings.TrimSuffix(strings.TrimSpace(line), "}") + `, "Severity_ID": 1}`
	if err := os.WriteFile(filepath.Join(out, "findings.jsonl"), []byte(evil+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := collectFindings(dir, "any-job", nil); err == nil || n != 0 || !strings.Contains(err.Error(), "differ only in case") {
		t.Fatalf("accepted %d finding(s): %v", n, err)
	}
	for v, want := range map[string]string{`{"a":{"B":1,"b":2}}`: "b", `[{"x":1},{"Y":1,"y":2}]`: "y", `{"a":1,"b":{"a":2}}`: ""} {
		var doc any
		if err := json.Unmarshal([]byte(v), &doc); err != nil || caseCollision(doc) != want {
			t.Errorf("%s: %q, want %q", v, caseCollision(doc), want)
		}
	}
}
