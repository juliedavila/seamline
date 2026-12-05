package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/ticket"
)

// Claim: "seamline version" prints the version and exits 0.
func TestVersionPrintsTheVersion(t *testing.T) {
	t.Parallel()
	got := seamline(t, "version")
	if got.code != 0 || got.stdout != orchestrator.HarnessVersion()+"\n" {
		t.Errorf("version: exit %d, stdout %q, want exit 0 and %q\nstderr: %s", got.code, got.stdout, orchestrator.HarnessVersion(), got.stderr)
	}
}

// Claim: with no command at all, the answer is the usage text and exit
// code 1, not a crash.
func TestNoCommandIsUsage(t *testing.T) {
	t.Parallel()
	seamline(t).refused(t, "no command", usageText)
}

// Claim: asking a command for help is not a failure.
func TestHelpIsExitCodeZero(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"run", "gate", "serve", "keygen"} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			got := seamline(t, command, "-h")
			if got.code != 0 || !strings.Contains(got.stderr, "-") || got.stdout != "" {
				t.Errorf("%s -h: exit %d, want 0 with the flags on stderr\nstdout: %s\nstderr: %s", command, got.code, got.stdout, got.stderr)
			}
		})
	}
}

// Claim: keygen writes a matching key pair, creating the directory, and the
// signing key is readable by its owner only.
func TestKeygenWritesAMatchingPair(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "keys", "current")
	got := seamline(t, "keygen", "-out", out)
	if got.code != 0 || got.stdout != "" {
		t.Fatalf("keygen: exit %d, stdout %q\nstderr: %s", got.code, got.stdout, got.stderr)
	}
	keyFile, pubFile := filepath.Join(out, "ticket.key"), filepath.Join(out, "ticket.pub")
	for _, file := range []string{keyFile, pubFile} {
		if !strings.Contains(got.stderr, file) {
			t.Errorf("keygen does not say it wrote %s:\n%s", file, got.stderr)
		}
	}
	priv, err := ticket.LoadPrivate(keyFile)
	if err != nil {
		t.Fatalf("the signing key does not load: %v", err)
	}
	pub, err := ticket.LoadPublic(pubFile)
	if err != nil {
		t.Fatalf("the public key does not load: %v", err)
	}
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Error("ticket.pub is not the public half of ticket.key")
	}
	st, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		t.Errorf("ticket.key has mode %v; nobody but its owner may read it", st.Mode().Perm())
	}
}

// Claim: without -out, keygen writes to the directory it is run in.
func TestKeygenDefaultsToTheWorkingDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if got := (invocation{dir: dir}).run(t, "keygen"); got.code != 0 {
		t.Fatalf("keygen: exit %d\nstderr: %s", got.code, got.stderr)
	}
	for _, name := range []string{"ticket.key", "ticket.pub"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("keygen without -out: %v", err)
		}
	}
}

// Claim: keygen never overwrites a key that proxies may already trust. A
// second run in the same directory is refused and the key is unchanged.
func TestKeygenNeverOverwritesAKey(t *testing.T) {
	t.Parallel()
	out := t.TempDir()
	if got := seamline(t, "keygen", "-out", out); got.code != 0 {
		t.Fatalf("first keygen: exit %d\nstderr: %s", got.code, got.stderr)
	}
	before, err := os.ReadFile(filepath.Join(out, "ticket.key"))
	if err != nil {
		t.Fatal(err)
	}
	seamline(t, "keygen", "-out", out).refused(t, "second keygen", "ticket.key")
	after, err := os.ReadFile(filepath.Join(out, "ticket.key"))
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("the existing key changed (read error: %v)", err)
	}
}

// Claim: when only the public key is in the way, keygen still fails, so
// nobody is left believing a new pair was written.
func TestKeygenFailsWhenThePublicKeyExists(t *testing.T) {
	t.Parallel()
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "ticket.pub"), []byte("an older key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	seamline(t, "keygen", "-out", out).refused(t, "keygen over a public key", "ticket.pub")
	if got, _ := os.ReadFile(filepath.Join(out, "ticket.pub")); string(got) != "an older key\n" {
		t.Errorf("the existing public key changed: %q", got)
	}
}

// Claim: a directory keygen cannot create is an error with exit code 1.
func TestKeygenReportsADirectoryItCannotCreate(t *testing.T) {
	t.Parallel()
	blocker := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	seamline(t, "keygen", "-out", filepath.Join(blocker, "keys")).refused(t, "keygen under a file", "seamline:")
}

// Claim: the service is only worth starting when some app has a pipeline
// binding, and the startup count is the number of apps that have one.
func TestRegistryForService(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	load := func(name string, v any) (orchestrator.Registry, orchestrator.Runner, int, error) {
		file := filepath.Join(dir, name)
		writeJSONFile(t, file, v)
		return registryForService(file)
	}

	reg, runner, bound, err := load("two-bound.json", boundRegistry(2))
	if err != nil || runner == nil || bound != 2 || len(reg.Apps) != 3 {
		t.Errorf("two of three apps bound: runner %v, bound %d, apps %d, err %v; want a runner, 2, 3, nil", runner, bound, len(reg.Apps), err)
	}

	_, runner, bound, err = load("none-bound.json", boundRegistry(0))
	if err == nil || !strings.Contains(err.Error(), "no app in the registry has a pipeline binding") || runner != nil || bound != 0 {
		t.Errorf("no app bound: runner %v, bound %d, err %v; want a refusal", runner, bound, err)
	}

	broken := boundRegistry(1)
	broken.ProxyURL = "not a url"
	_, runner, bound, err = load("broken.json", broken)
	if err == nil || !strings.Contains(err.Error(), "proxy_url") || runner != nil || bound != 0 {
		t.Errorf("registry that does not validate: runner %v, bound %d, err %v; want the registry's own problem", runner, bound, err)
	}

	_, runner, _, err = registryForService(filepath.Join(dir, "missing.json"))
	if err == nil || runner != nil {
		t.Errorf("missing registry: runner %v, err %v; want an error", runner, err)
	}
}

// Claim: the service gives up on a caller that never finishes its request
// headers, within a time that neither cuts off a slow caller nor lets a
// stalled one hold a connection.
func TestTheServiceLimitsHowLongACallerMayTakeToSendHeaders(t *testing.T) {
	if headerReadLimit < time.Second || headerReadLimit > time.Minute {
		t.Fatalf("the service waits %s for request headers", headerReadLimit)
	}
}
