package pluginkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: evidence a plugin files is redacted before it is written, whatever
// the plugin. A response that leaked a secret is the finding; the secret
// itself is not kept.
func TestEvidenceIsRedactedBeforeItIsStored(t *testing.T) {
	dir := t.TempDir()
	job := `{"spec_version":"1.0","job_id":"job-1","release":{"app":"orders-api","version":"1","commit":"0000000","env":"qa"},
		"target":{"base_url":"http://app.example.test"},"personas":[],"profile":"release-fast","budget":{"max_requests":1,"max_minutes":1}}`
	file := filepath.Join(dir, "job.json")
	if err := os.WriteFile(file, []byte(job), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: file, WorkDir: dir, ProxyURL: "http://j:t@proxy.example.test:8080"})
	if err != nil {
		t.Fatal(err)
	}
	leak := "HTTP 200\n" + `{"db":"postgres://app:hunter2-very-secret@db.internal/orders","owner":"alice@example.com","note":"kept"}` +
		"\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz012345"
	err = k.Report(Finding{Check: "exposed-config", Title: "t", Description: "d", Severity: 4, Weakness: "w", CWE: "CWE-200", Method: "GET", Path: "/debug/config", Confirmed: true},
		map[string][]byte{"exchange.txt": []byte(leak)})
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	_ = filepath.Walk(filepath.Join(dir, "out", "evidence"), func(p string, info os.FileInfo, _ error) error {
		if info != nil && !info.IsDir() {
			stored, _ = os.ReadFile(p)
		}
		return nil
	})
	got := string(stored)
	for _, secret := range []string{"hunter2-very-secret", "alice@example.com", "abcdefghijklmnopqrstuvwxyz012345"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q is in the stored evidence:\n%s", secret, got)
		}
	}
	if !strings.Contains(got, "kept") || !strings.Contains(got, "[redacted:") || !strings.Contains(got, "HTTP 200") {
		t.Errorf("the rest of the evidence should survive, with markers:\n%s", got)
	}
}
