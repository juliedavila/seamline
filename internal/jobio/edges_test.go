package jobio

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: the plugin container can start its command through the helper that
// Fetch installs. The copy is this program, whole, and executable even when
// an earlier copy at the same place was not.
func TestFetchInstallsAnExecutableCopyOfTheRunningProgram(t *testing.T) {
	s := &store{objects: map[string][]byte{"/job.json": []byte(`{}`)}}
	srv := httptest.NewServer(s)
	defer srv.Close()

	task := t.TempDir()
	helper := filepath.Join(task, filepath.FromSlash(HelperPath))
	if err := os.MkdirAll(filepath.Dir(helper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("an earlier copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Fetch(task, srv.URL+"/job.json", "", "", true); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(helper)
	if err != nil {
		t.Fatalf("the helper was not installed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the helper is %d bytes, the running program is %d", len(got), len(want))
	}
	info, err := os.Stat(helper)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("the helper's mode is %v, so the plugin's user cannot run it", info.Mode().Perm())
	}
}

// Claim: when the exit marker cannot be written, Run says so on standard
// error, because the collector will wait for a file that is not coming.
// When the marker is written, Run says nothing.
func TestRunSaysWhenTheExitMarkerCannotBeWritten(t *testing.T) {
	captured, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	real := os.Stderr
	os.Stderr = captured
	t.Cleanup(func() {
		os.Stderr = real
		_ = captured.Close()
	})
	said := func() string {
		t.Helper()
		b, err := os.ReadFile(captured.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	if code := Run(t.TempDir(), []string{"sh", "-c", "exit 0"}); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if got := said(); got != "" {
		t.Fatalf("a clean run wrote to standard error: %q", got)
	}
	// The plugin's exit code is still returned when there is nowhere to
	// record it.
	missing := filepath.Join(t.TempDir(), "no-such-directory")
	if code := Run(missing, []string{"sh", "-c", "exit 3"}); code != 3 {
		t.Fatalf("exit code %d", code)
	}
	if got := said(); !strings.Contains(got, "exit marker not written") {
		t.Fatalf("nothing said about the missing marker: %q", got)
	}
}
