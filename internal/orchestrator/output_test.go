//go:build unix

package orchestrator

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Claim: nothing a plugin leaves in its work directory can make the harness
// read one of its own files, wait forever, or count a non-summary as one.
func TestPluginOutputIsReadAsHostileInput(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "harness-secret.json")
	if err := os.WriteFile(secret, []byte(`{"signing_key":"do-not-copy"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	work := func(t *testing.T) (string, string) {
		dir := t.TempDir()
		out := filepath.Join(dir, "out")
		if err := os.Mkdir(out, 0o755); err != nil {
			t.Fatal(err)
		}
		return dir, out
	}
	both := func(t *testing.T, dir string) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if s, err := readSummary(dir); err == nil || s != nil {
				t.Errorf("summary accepted: %s, %v", s, err)
			}
			if n, err := collectFindings(dir, "job-1", nil); err == nil || n != 0 {
				t.Errorf("findings accepted: %d, %v", n, err)
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("reading the plugin's output blocked")
		}
	}

	t.Run("a link to a harness file", func(t *testing.T) {
		dir, out := work(t)
		for _, name := range []string{"summary.json", "findings.jsonl"} {
			if err := os.Symlink(secret, filepath.Join(out, name)); err != nil {
				t.Fatal(err)
			}
		}
		both(t, dir)
	})
	t.Run("a pipe nobody writes to", func(t *testing.T) {
		dir, out := work(t)
		for _, name := range []string{"summary.json", "findings.jsonl"} {
			if err := syscall.Mkfifo(filepath.Join(out, name), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		both(t, dir)
	})
	t.Run("an out directory that is a link", func(t *testing.T) {
		dir := t.TempDir()
		elsewhere := t.TempDir()
		for _, name := range []string{"summary.json", "findings.jsonl"} {
			if err := os.WriteFile(filepath.Join(elsewhere, name), []byte(`{"ok":true}`), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(elsewhere, filepath.Join(dir, "out")); err != nil {
			t.Fatal(err)
		}
		both(t, dir)
	})
	t.Run("a summary over the size limit", func(t *testing.T) {
		dir, out := work(t)
		big := `{"pad":"` + strings.Repeat("a", maxSummaryBytes) + `"}`
		if err := os.WriteFile(filepath.Join(out, "summary.json"), []byte(big), 0o644); err != nil {
			t.Fatal(err)
		}
		if s, err := readSummary(dir); err == nil || s != nil {
			t.Fatalf("accepted %d bytes", len(s))
		}
	})
	t.Run("a summary that is not an object", func(t *testing.T) {
		for _, body := range []string{"null", "[]", `"done"`, "7", "", "{not json"} {
			dir, out := work(t)
			if err := os.WriteFile(filepath.Join(out, "summary.json"), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if s, err := readSummary(dir); err == nil || s != nil {
				t.Errorf("%q counted as a summary", body)
			}
		}
	})
	t.Run("a plain summary and no summary", func(t *testing.T) {
		dir, out := work(t)
		if s, err := readSummary(dir); err != nil || s != nil {
			t.Fatalf("no summary: %s, %v", s, err)
		}
		if _, err := openOutput(dir, "findings.jsonl", maxFindingsBytes); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing findings: %v", err)
		}
		if err := os.WriteFile(filepath.Join(out, "summary.json"), []byte(" {\"requests\":3}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if s, err := readSummary(dir); err != nil || string(s) != `{"requests":3}` {
			t.Fatalf("plain summary: %s, %v", s, err)
		}
	})
}
