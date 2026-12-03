package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: the gate judges a finding on the fields the validator checked. A
// second key that differs only in case cannot lower its severity or clear
// its confirmation.
func TestTheGateReadsFieldsByTheirExactNames(t *testing.T) {
	raw, err := os.ReadFile("../../spec/examples/finding.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["severity_id"] = 4
	seam := doc["unmapped"].(map[string]any)["seamline"].(map[string]any)
	seam["confirmed"] = true
	seam["Confirmed"] = false
	doc["Finding_Info"] = map[string]any{"uid": "0000000000000000", "title": "nothing to see"}
	line, _ := json.Marshal(doc)
	evil := strings.TrimSuffix(string(line), "}") + `,"Severity_ID":1,"SEVERITY_ID":1}`
	file := filepath.Join(t.TempDir(), "findings.jsonl")
	if err := os.WriteFile(file, []byte(evil+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFindings(file)
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	want := doc["finding_info"].(map[string]any)
	if got[0].Severity != 4 || !got[0].Confirmed || got[0].Fingerprint != want["uid"] || got[0].Title != want["title"] {
		t.Fatalf("the gate read %+v", got[0])
	}
}
