package orchestrator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: the harness reads a finding as a reader. A field it does not know,
// from a plugin written for a later 1.x, is ignored and the finding counts.
func TestAFindingWithAFieldFromALaterVersionIsAccepted(t *testing.T) {
	raw, err := os.ReadFile("../../spec/examples/finding.json")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(strings.Fields(string(raw)), " ")
	// One unknown field at the top, one inside the closed seamline object.
	line = strings.TrimSuffix(strings.TrimSpace(line), "}") + `, "added_in_1_4": {"x": 1}}`
	line = strings.Replace(line, `"seamline": {`, `"seamline": {"added_later": true, `, 1)
	if !strings.Contains(line, "added_later") {
		t.Fatal("the example finding has no seamline object to extend")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out", "findings.jsonl"), []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	job := line[strings.Index(line, `"job_id": "`)+len(`"job_id": "`):]
	job = job[:strings.Index(job, `"`)]
	if n, err := collectFindings(dir, job, nil); err != nil || n != 1 {
		t.Fatalf("accepted %d finding(s): %v", n, err)
	}
	// A known field with a wrong value is still refused.
	bad := strings.Replace(line, `"severity_id": `, `"severity_id": "high", "was": `, 1)
	if err := os.WriteFile(filepath.Join(dir, "out", "findings.jsonl"), []byte(bad+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := collectFindings(dir, job, nil); err == nil {
		t.Fatalf("a finding with a wrong severity was accepted (%d)", n)
	}
}

// Claim: a run record is read only if its spec_version is 1.x. A record
// with none, or from another major version, is refused; one with a field
// this harness does not know is read.
func TestARunRecordOfAnotherMajorVersionIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		ok   bool
	}{
		"this version":         {`{"spec_version":"1.0","run_id":"r","status":"complete"}`, true},
		"a later 1.x, new key": {`{"spec_version":"1.7","run_id":"r","status":"complete","added_later":[1]}`, true},
		"no version":           {`{"run_id":"r","status":"complete"}`, false},
		"0.1":                  {`{"spec_version":"0.1","run_id":"r","status":"complete"}`, false},
		"2.0":                  {`{"spec_version":"2.0","run_id":"r","status":"complete"}`, false},
		"1.x with a suffix":    {`{"spec_version":"1.0-evil","run_id":"r","status":"complete"}`, false},
	} {
		path := filepath.Join(t.TempDir(), "run.json")
		if err := os.WriteFile(path, []byte(c.body), 0o644); err != nil {
			t.Fatal(err)
		}
		rec, err := ReadRecord(path)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok=%v", name, err, c.ok)
		}
		if c.ok && rec.RunID != "r" {
			t.Errorf("%s: record not read: %+v", name, rec)
		}
	}
}
