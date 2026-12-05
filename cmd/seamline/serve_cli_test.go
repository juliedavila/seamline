package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// A service that gets as far as listening must not outlive its test. Every
// test here that expects an early exit names a certificate file that does
// not exist, so a service that starts anyway stops at once.
func missingCert(fx fixture) []string {
	return []string{"-listen", "127.0.0.1:0", "-tls-cert", filepath.Join(fx.dir, "no-such-cert.pem"), "-tls-key", filepath.Join(fx.dir, "no-such-cert.key")}
}

func (fx fixture) serveArgs(extra ...string) []string {
	return append([]string{"serve", "-registry", fx.registry, "-key", fx.key, "-out", fx.out, "-state", fx.state}, extra...)
}

// Claim: serve needs a registry and a key. Without either it prints the
// usage text and exits 1.
func TestServeRefusesAMissingFlag(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, boundRegistry(1))
	for name, args := range map[string][]string{
		"without -registry": {"serve", "-key", fx.key, "-listen", "127.0.0.1:0"},
		"without -key":      {"serve", "-registry", fx.registry, "-listen", "127.0.0.1:0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seamline(t, args...).refused(t, "serve "+name, usageText)
		})
	}
}

// Claim: a service that could do nothing useful, or could not be trusted,
// does not start: exit code 1, the reason on stderr, and no startup line.
func TestServeRefusesToStart(t *testing.T) {
	t.Parallel()
	bound := newFixture(t, boundRegistry(1))
	unbound := newFixture(t, boundRegistry(0))
	badKey := filepath.Join(bound.dir, "bad.key")
	if err := os.WriteFile(badKey, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	notADir := filepath.Join(bound.dir, "runs-is-a-file")
	if err := os.WriteFile(notADir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		args []string
		why  string
	}{
		{"no app has a pipeline binding", unbound.serveArgs(), "no app in the registry has a pipeline binding"},
		{"registry file missing", []string{"serve", "-registry", filepath.Join(bound.dir, "no-such-registry.json"), "-key", bound.key, "-out", bound.out, "-state", bound.state}, "no-such-registry.json"},
		{"key file is not a key", []string{"serve", "-registry", bound.registry, "-key", badKey, "-out", bound.out, "-state", bound.state}, "ticket signing key: "},
		{"run directory cannot be read", []string{"serve", "-registry", bound.registry, "-key", bound.key, "-out", notADir, "-state", bound.state}, "closing interrupted runs: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := seamline(t, append(c.args, missingCert(bound)...)...)
			got.refused(t, c.name, c.why)
			if strings.Contains(got.stderr, `"msg":"startup"`) {
				t.Errorf("the service started:\n%s", got.stderr)
			}
		})
	}
}

// Claim: a TLS key without a certificate is a failed start, never a quiet
// fall back to plain HTTP.
func TestServeWithHalfATLSPairDoesNotServePlainHTTP(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, boundRegistry(1))
	got := invocation{within: 10 * time.Second}.run(t, fx.serveArgs("-listen", "127.0.0.1:0", "-tls-key", filepath.Join(fx.dir, "no-such-cert.key"))...)
	got.refused(t, "serve with -tls-key and no -tls-cert", "seamline:")
}

// Claim: at startup the service closes the runs its last stop cut off,
// records each as an error and says so, and leaves finished runs alone.
// The startup line says how many apps have a pipeline and that TLS is on.
func TestServeClosesInterruptedRunsAtStartup(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, boundRegistry(2))
	cut := filepath.Join(fx.out, "r20260101t000000-0123456789ab")
	finished := filepath.Join(fx.out, "r20260101t000001-0123456789ab")
	for dir, status := range map[string]string{cut: orchestrator.StatusRunning, finished: orchestrator.StatusComplete} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeRunRecord(t, dir, status)
	}

	// The certificate does not exist, so the service stops once it listens.
	got := seamline(t, fx.serveArgs(missingCert(fx)...)...)
	if got.code != 1 || !strings.Contains(got.stderr, "no-such-cert.pem") {
		t.Fatalf("exit %d, want 1 for the missing certificate\nstderr: %s", got.code, got.stderr)
	}
	if strings.Contains(got.stderr, "closing interrupted runs") {
		t.Errorf("closing the interrupted run was reported as a failure:\n%s", got.stderr)
	}
	var interrupted, startup string
	for _, line := range strings.Split(got.stderr, "\n") {
		switch {
		case strings.Contains(line, `"event":"interrupted"`):
			interrupted = line
		case strings.Contains(line, `"msg":"startup"`):
			startup = line
		}
	}
	if !strings.Contains(interrupted, filepath.Base(cut)) || !strings.Contains(interrupted, `"status":"error"`) || strings.Contains(got.stderr, filepath.Base(finished)) {
		t.Errorf("want one interrupted line, for %s as an error:\n%s", filepath.Base(cut), got.stderr)
	}
	if !strings.Contains(startup, `"apps_with_pipeline":2`) || !strings.Contains(startup, `"tls":true`) {
		t.Errorf("startup line %q; want 2 apps with a pipeline and tls true", startup)
	}

	rec, err := orchestrator.ReadRecord(filepath.Join(cut, "run.json"))
	if err != nil || rec.Status != orchestrator.StatusError || rec.Problem != orchestrator.Interrupted {
		t.Errorf("the interrupted run: status %q, problem %q, err %v; want an error that names the interruption", rec.Status, rec.Problem, err)
	}
	rec, err = orchestrator.ReadRecord(filepath.Join(finished, "run.json"))
	if err != nil || rec.Status != orchestrator.StatusComplete {
		t.Errorf("the finished run: status %q, err %v; want it left complete", rec.Status, err)
	}
}

// Claim: without TLS flags the service answers plain HTTP. SIGHUP applies
// a changed registry and refuses one that does not load, keeping the one
// in use. SIGTERM with no scan in flight is a clean stop, exit code 0.
//
// Every signal is sent only after the service has shown it is ready for
// it: it answers HTTP, which it does only once its handlers are installed.
func TestServeAnswersReloadsAndStopsCleanly(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, boundRegistry(1))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], fx.serveArgs("-listen", addr)...)
	cmd.Env = childEnv()
	cmd.Dir = fx.dir
	cmd.WaitDelay = time.Second
	var stderr syncBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	// until waits for a condition, and gives up when the service exits.
	until := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.After(waitLimit / 2)
		for !cond() {
			select {
			case err := <-exited:
				t.Fatalf("waiting for %s: the service exited (%v)\nstderr: %s", what, err, stderr.String())
			case <-deadline:
				t.Fatalf("waiting for %s: gave up\nstderr: %s", what, stderr.String())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	client := &http.Client{Timeout: 2 * time.Second}
	healthy := func() bool {
		resp, err := client.Get("http://" + addr + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	logged := func(parts ...string) func() bool {
		return func() bool {
			for _, line := range strings.Split(stderr.String(), "\n") {
				all := true
				for _, part := range parts {
					all = all && strings.Contains(line, part)
				}
				if all {
					return true
				}
			}
			return false
		}
	}

	until("the service to answer over plain HTTP", healthy)
	if !logged(`"msg":"startup"`, `"apps_with_pipeline":1`, `"tls":false`, addr)() {
		t.Errorf("no startup line with 1 app, tls false and the address:\n%s", stderr.String())
	}

	fx.setRegistry(t, boundRegistry(2))
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	until("the changed registry to be applied", logged(`"msg":"reload"`, `"event":"applied"`, `"apps_with_pipeline":2`))

	if err := os.WriteFile(fx.registry, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	until("the broken registry to be refused", logged(`"msg":"reload"`, `"event":"refused"`, `"problem"`))
	if !healthy() {
		t.Errorf("the service stopped answering after a refused reload:\n%s", stderr.String())
	}
	if strings.Count(stderr.String(), `"event":"applied"`) != 1 {
		t.Errorf("a registry that does not load was applied:\n%s", stderr.String())
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Errorf("stopped with %v, want exit code 0\nstderr: %s", err, stderr.String())
		}
	case <-time.After(waitLimit / 2):
		t.Fatalf("the service did not stop on SIGTERM\nstderr: %s", stderr.String())
	}
	if !logged(`"msg":"shutdown"`, `"event":"signal"`)() || strings.Contains(stderr.String(), "runs still in flight") {
		t.Errorf("want a shutdown line and no runs left in flight:\n%s", stderr.String())
	}
}
