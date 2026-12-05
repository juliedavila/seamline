package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/ticket"
)

// waitLimit is the longest any test waits for the command.
const waitLimit = 30 * time.Second

// outcome is what a pipeline sees of one command: the exit code and the two
// streams.
type outcome struct {
	code           int
	stdout, stderr string
}

// invocation says where and how the command is run.
type invocation struct {
	dir    string        // working directory; a new temporary one when empty
	env    []string      // added to the environment
	within time.Duration // time limit; waitLimit when zero
}

// childEnv is the caller's environment without the variable that names a
// default key file, so a test decides whether the command has a key.
//
// Under the race detector a process that exits 0 first sleeps for a second,
// to let reports from other goroutines finish. The command has nothing left
// running when it exits, so the child is told not to wait.
func childEnv(extra ...string) []string {
	env := []string{"SEAMLINE_TEST_AS_MAIN=1"}
	gorace := "atexit_sleep_ms=0"
	for _, kv := range os.Environ() {
		switch {
		case strings.HasPrefix(kv, "SEAMLINE_TICKET_KEY_FILE="):
		case strings.HasPrefix(kv, "GORACE="):
			gorace = strings.TrimPrefix(kv, "GORACE=") + " " + gorace
		default:
			env = append(env, kv)
		}
	}
	return append(append(env, "GORACE="+gorace), extra...)
}

// run runs this test binary as the seamline command and waits for it.
func (iv invocation) run(t *testing.T, args ...string) outcome {
	t.Helper()
	if iv.dir == "" {
		iv.dir = t.TempDir()
	}
	if iv.within == 0 {
		iv.within = waitLimit
	}
	ctx, cancel := context.WithTimeout(context.Background(), iv.within)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = childEnv(iv.env...)
	cmd.Dir = iv.dir
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	out := outcome{stdout: stdout.String(), stderr: stderr.String()}
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		t.Fatalf("seamline %v did not exit within %s\nstderr: %s", args, iv.within, out.stderr)
	case errors.As(err, &exit):
		out.code = exit.ExitCode()
	case err != nil:
		t.Fatalf("seamline %v: %v", args, err)
	}
	return out
}

func seamline(t *testing.T, args ...string) outcome {
	t.Helper()
	return invocation{}.run(t, args...)
}

// refused checks that the command stopped with exit code 1, said why on
// stderr, and printed nothing a pipeline could take for a result.
func (o outcome) refused(t *testing.T, what, why string) {
	t.Helper()
	if o.code != 1 {
		t.Errorf("%s: exit %d, want 1\nstderr: %s", what, o.code, o.stderr)
	}
	if !strings.Contains(o.stderr, why) {
		t.Errorf("%s: stderr does not say %q:\n%s", what, why, o.stderr)
	}
	if o.stdout != "" {
		t.Errorf("%s: printed a result on stdout:\n%s", what, o.stdout)
	}
}

const usageText = "usage: seamline version"

// syncBuffer collects a running command's output while a test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// okScript is a plugin that finishes cleanly and finds nothing.
const okScript = `mkdir -p "$SEAMLINE_WORK/out" && echo '{"plugin":"fake"}' > "$SEAMLINE_WORK/out/summary.json"`

// exampleFingerprint is the fingerprint of the spec's example finding.
const exampleFingerprint = "b1946ac92492d2347c6235b4d2611184"

// findingScript is a plugin that finishes cleanly and reports the spec's
// example finding (severity 4, confirmed) for the job it was given.
func findingScript(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../spec/examples/finding.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["unmapped"].(map[string]any)["seamline"].(map[string]any)["job_id"] = "JOBID"
	line, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	template := filepath.Join(t.TempDir(), "finding.template")
	if err := os.WriteFile(template, append(line, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return okScript + `; J=$(sed -n 's/.*"job_id": "\(.*\)",/\1/p' "$SEAMLINE_JOB"); sed "s/JOBID/$J/" '` + template + `' > "$SEAMLINE_WORK/out/findings.jsonl"`
}

// shopApp is an app with one pre-production environment and the default
// profile, which runs the plugin named fake.
func shopApp() orchestrator.App {
	return orchestrator.App{
		Environments: map[string]orchestrator.Environment{
			"staging": {BaseURL: "http://shop.example.test", Hosts: []string{"shop.example.test:80"}},
		},
		Profiles: map[string]orchestrator.Profile{
			orchestrator.DefaultProfile: {Plugins: []string{"fake"}, MaxRequests: 10, MaxMinutes: 1},
		},
	}
}

// testRegistry is a registry with one app, shop, whose plugin runs script
// as a local process.
func testRegistry(script string, policy *gate.Policy) orchestrator.Registry {
	app := shopApp()
	app.Gate = policy
	return orchestrator.Registry{
		ProxyURL: "http://proxy.example.test:8080",
		Runner:   orchestrator.RunnerConfig{Kind: "exec"},
		Plugins:  map[string]orchestrator.Plugin{"fake": {Command: []string{"/bin/sh", "-c", script}}},
		Apps:     map[string]orchestrator.App{"shop": app},
	}
}

func testPipeline() *orchestrator.Pipeline {
	return &orchestrator.Pipeline{
		Issuer: "https://issuer.example.test", Audience: "seamline",
		Match: map[string][]string{"sub": {"pipeline-1"}},
	}
}

// boundRegistry is a registry in which n apps have a pipeline binding and
// one more app has none.
func boundRegistry(n int) orchestrator.Registry {
	reg := testRegistry(okScript, nil)
	for i := 0; i < n; i++ {
		app := shopApp()
		app.Pipeline = testPipeline()
		reg.Apps["bound-"+string(rune('a'+i))] = app
	}
	return reg
}

func enforce() *gate.Policy { return &gate.Policy{Mode: gate.Enforce} }

func writeJSONFile(t *testing.T, file string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// fixture is a directory holding a registry file, a ticket signing key and
// the places a command writes to.
type fixture struct {
	dir, registry, key, out, state string
}

func newFixture(t *testing.T, reg orchestrator.Registry) fixture {
	t.Helper()
	dir := t.TempDir()
	fx := fixture{dir: dir, registry: filepath.Join(dir, "registry.json"), key: filepath.Join(dir, "ticket.key"),
		out: filepath.Join(dir, "runs"), state: filepath.Join(dir, "state")}
	writeJSONFile(t, fx.registry, reg)
	_, priv, err := ticket.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.key, []byte(ticket.EncodePrivate(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	return fx
}

// setRegistry replaces the fixture's registry file.
func (fx fixture) setRegistry(t *testing.T, reg orchestrator.Registry) {
	t.Helper()
	writeJSONFile(t, fx.registry, reg)
}

// scan runs "seamline run" for a release of shop to staging.
func (fx fixture) scan(t *testing.T, extra ...string) outcome {
	t.Helper()
	args := []string{"run", "-registry", fx.registry, "-key", fx.key, "-app", "shop", "-version", "1.2.3",
		"-commit", "0123456789abcdef", "-env", "staging", "-out", fx.out, "-state", fx.state}
	return seamline(t, append(args, extra...)...)
}

// regate runs "seamline gate" on a run directory.
func (fx fixture) regate(t *testing.T, runDir string) outcome {
	t.Helper()
	return seamline(t, "gate", "-registry", fx.registry, "-run", runDir, "-state", fx.state)
}

// record reads the run record a scan printed.
func (o outcome) record(t *testing.T) orchestrator.Record {
	t.Helper()
	var rec orchestrator.Record
	if err := json.Unmarshal([]byte(o.stdout), &rec); err != nil {
		t.Fatalf("stdout is not a run record: %v\nstdout: %s\nstderr: %s", err, o.stdout, o.stderr)
	}
	return rec
}

// decision reads the gate decision "seamline gate" printed.
func (o outcome) decision(t *testing.T) gate.Decision {
	t.Helper()
	var d gate.Decision
	if err := json.Unmarshal([]byte(o.stdout), &d); err != nil || d.Decision == "" {
		t.Fatalf("stdout is not a gate decision: %v\nstdout: %s\nstderr: %s", err, o.stdout, o.stderr)
	}
	return d
}

// handRun writes a finished run with no findings into a new run directory.
func handRun(t *testing.T, status string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "r20260101t000000-0123456789ab")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeRunRecord(t, dir, status)
	if err := os.WriteFile(filepath.Join(dir, "findings.jsonl"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeRunRecord writes run.json for a release of shop to staging.
func writeRunRecord(t *testing.T, dir, status string) {
	t.Helper()
	writeJSONFile(t, filepath.Join(dir, "run.json"), orchestrator.Record{
		SpecVersion: orchestrator.SpecVersion, RunID: filepath.Base(dir), Status: status,
		Release: orchestrator.Release{App: "shop", Version: "1.2.3", Commit: "0123456789abcdef", Env: "staging",
			Profile: orchestrator.DefaultProfile},
		Plugins: []orchestrator.PluginResult{},
	})
}
