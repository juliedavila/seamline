package pluginkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: a plugin built today runs a job written by a later 1.x harness. It
// ignores fields it does not know, accepts any 1.x spec version, and still
// refuses a job that is wrong in a way it does know.
func TestAPluginReadsAJobFromALaterHarness(t *testing.T) {
	job := func(specVersion, extra string) error {
		dir := t.TempDir()
		raw := `{"spec_version":"` + specVersion + `","job_id":"job-1","release":{"app":"orders-api","version":"1","commit":"0000000","env":"qa"` + extra + `},
			"target":{"base_url":"http://app.example.test"},"personas":[],"profile":"release-fast",
			"budget":{"max_requests":1,"max_minutes":1}` + extra + `}`
		file := filepath.Join(dir, "job.json")
		if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: file, WorkDir: dir, ProxyURL: "http://j:t@proxy.example.test:8080"})
		return err
	}
	if err := job("1.0", ""); err != nil {
		t.Fatalf("today's job: %v", err)
	}
	if err := job("1.7", `,"added_in_a_later_release":{"anything":true}`); err != nil {
		t.Errorf("a later 1.x job with new fields, at the root and nested, was refused: %v", err)
	}
	for _, version := range []string{"0.1", "2.0", "1", ""} {
		if err := job(version, ""); err == nil || !strings.Contains(err.Error(), "spec_version") {
			t.Errorf("spec version %q should be refused by name, got %v", version, err)
		}
	}
}
