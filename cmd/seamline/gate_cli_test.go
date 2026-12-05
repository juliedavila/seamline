package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/sink"
)

// Claim: "seamline gate" prints the new decision and exits with the same
// documented codes as a run.
func TestGateExitCodes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		mode     string
		status   string
		code     int
		decision string
	}{
		{"enforce, complete", gate.Enforce, orchestrator.StatusComplete, 0, gate.Pass},
		{"enforce, partial", gate.Enforce, orchestrator.StatusPartial, 1, gate.Error},
		{"enforce, error", gate.Enforce, orchestrator.StatusError, 1, gate.Error},
		{"warn, complete", gate.Warn, orchestrator.StatusComplete, 0, gate.Pass},
		{"warn, partial", gate.Warn, orchestrator.StatusPartial, 2, gate.Error},
		{"warn, error", gate.Warn, orchestrator.StatusError, 1, gate.Error},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t, testRegistry(okScript, &gate.Policy{Mode: c.mode}))
			runDir := handRun(t, c.status)
			got := fx.regate(t, runDir)
			d := got.decision(t)
			if got.code != c.code || d.Decision != c.decision || d.Mode != c.mode {
				t.Errorf("exit %d, decision %q in mode %q; want exit %d, %q\nstderr: %s", got.code, d.Decision, d.Mode, c.code, c.decision, got.stderr)
			}
			if _, err := os.Stat(filepath.Join(runDir, "gate.json")); err != nil {
				t.Errorf("gate.json was not written beside the run: %v", err)
			}
		})
	}
}

// Claim: gate needs a registry and a run directory. Without either it
// prints the usage text and exits 1.
func TestGateRefusesAMissingFlag(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, testRegistry(okScript, enforce()))
	runDir := handRun(t, orchestrator.StatusComplete)
	for name, args := range map[string][]string{
		"without -registry": {"gate", "-run", runDir, "-state", fx.state},
		"without -run":      {"gate", "-registry", fx.registry, "-state", fx.state},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seamline(t, args...).refused(t, "gate "+name, usageText)
		})
	}
}

// Claim: a run that cannot be judged is exit code 1 with the reason on
// stderr and no decision on stdout. In particular an app without a gate
// policy is refused: its finished run must not read as a pass.
func TestGateRefusesWhatItCannotJudge(t *testing.T) {
	t.Parallel()
	gated := newFixture(t, testRegistry(okScript, enforce()))
	ungated := newFixture(t, testRegistry(okScript, nil))
	complete := handRun(t, orchestrator.StatusComplete)

	empty := t.TempDir()

	noFindings := handRun(t, orchestrator.StatusComplete)
	if err := os.Rename(filepath.Join(noFindings, "findings.jsonl"), filepath.Join(noFindings, "findings.moved")); err != nil {
		t.Fatal(err)
	}

	otherApp := handRun(t, orchestrator.StatusComplete)
	writeJSONFile(t, filepath.Join(otherApp, "run.json"), orchestrator.Record{
		SpecVersion: orchestrator.SpecVersion, RunID: filepath.Base(otherApp), Status: orchestrator.StatusComplete,
		Release: orchestrator.Release{App: "ledger", Version: "1.2.3", Commit: "0123456789abcdef", Env: "staging"},
		Plugins: []orchestrator.PluginResult{},
	})

	otherMajor := handRun(t, orchestrator.StatusComplete)
	writeJSONFile(t, filepath.Join(otherMajor, "run.json"), orchestrator.Record{
		SpecVersion: "2.0", RunID: filepath.Base(otherMajor), Status: orchestrator.StatusComplete,
		Release: orchestrator.Release{App: "shop", Version: "1.2.3", Commit: "0123456789abcdef", Env: "staging"},
		Plugins: []orchestrator.PluginResult{},
	})

	for _, c := range []struct {
		name     string
		registry string
		runDir   string
		why      string
	}{
		{"registry file missing", filepath.Join(gated.dir, "no-such-registry.json"), complete, "no-such-registry.json"},
		{"run directory has no record", gated.registry, empty, "run.json"},
		{"record of another major version", gated.registry, otherMajor, "spec_version"},
		{"app has no gate policy", ungated.registry, complete, `app "shop" has no gate policy in the registry`},
		{"app is not in the registry", gated.registry, otherApp, `app "ledger" has no gate policy in the registry`},
		{"findings file missing", gated.registry, noFindings, "findings.jsonl"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			seamline(t, "gate", "-registry", c.registry, "-run", c.runDir, "-state", filepath.Join(t.TempDir(), "state")).
				refused(t, c.name, c.why)
		})
	}
}

// Claim: a decision that a required sink refused is still printed, and the
// command exits 1: a pass nobody recorded is not a pass a pipeline may act on.
func TestGateFailsWhenASinkRefusesTheDecision(t *testing.T) {
	t.Parallel()
	var asked atomic.Int64
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(hook.Close)
	reg := testRegistry(okScript, enforce())
	reg.Sinks = []sink.Config{{Kind: "webhook", URL: hook.URL, SecretEnv: "SEAMLINE_TEST_HOOK_SECRET"}}
	fx := newFixture(t, reg)
	runDir := handRun(t, orchestrator.StatusComplete)
	got := invocation{env: []string{"SEAMLINE_TEST_HOOK_SECRET=not-a-real-secret"}}.run(t,
		"gate", "-registry", fx.registry, "-run", runDir, "-state", fx.state)
	if got.code != 1 {
		t.Errorf("exit %d, want 1\nstdout: %s\nstderr: %s", got.code, got.stdout, got.stderr)
	}
	if d := got.decision(t); d.Decision != gate.Pass {
		t.Errorf("the decision printed was %q, want the pass that could not be recorded", d.Decision)
	}
	if asked.Load() == 0 {
		t.Error("the sink was never asked")
	}
}
