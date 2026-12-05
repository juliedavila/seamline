package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: "seamline run" prints the run record and exits with the documented
// code: without an enforcing gate the code says whether the scan can be
// trusted, and with one the gate decides.
func TestRunExitCodes(t *testing.T) {
	t.Parallel()
	warn := &gate.Policy{Mode: gate.Warn}
	for _, c := range []struct {
		name     string
		script   func(*testing.T) string
		policy   *gate.Policy
		code     int
		status   string
		decision string // "" when the app has no gate policy
		blocks   bool
	}{
		{"no gate, complete", nil, nil, 0, orchestrator.StatusComplete, "", false},
		{"no gate, partial", plain(okScript + "; exit 2"), nil, 2, orchestrator.StatusPartial, "", false},
		{"no gate, plugin failed", plain("exit 7"), nil, 1, orchestrator.StatusError, "", false},
		{"enforce, nothing found", nil, enforce(), 0, orchestrator.StatusComplete, gate.Pass, false},
		{"enforce, partial scan", plain(okScript + "; exit 2"), enforce(), 1, orchestrator.StatusPartial, gate.Error, true},
		{"enforce, plugin failed", plain("exit 7"), enforce(), 1, orchestrator.StatusError, gate.Error, true},
		{"warn, blocking finding", findingScript, warn, 0, orchestrator.StatusComplete, gate.Fail, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			script := okScript
			if c.script != nil {
				script = c.script(t)
			}
			fx := newFixture(t, testRegistry(script, c.policy))
			got := fx.scan(t)
			if got.code != c.code {
				t.Errorf("exit %d, want %d\nstderr: %s", got.code, c.code, got.stderr)
			}
			rec := got.record(t)
			if rec.Status != c.status {
				t.Errorf("status %q, want %q (problem: %s)", rec.Status, c.status, rec.Problem)
			}
			switch {
			case c.decision == "" && rec.Gate != nil:
				t.Errorf("a gate decision without a gate policy: %+v", rec.Gate)
			case c.decision != "" && (rec.Gate == nil || rec.Gate.Decision != c.decision || rec.Gate.BlocksRelease != c.blocks):
				t.Errorf("gate %+v, want decision %q, blocks_release %v", rec.Gate, c.decision, c.blocks)
			}
			// The record printed is the record kept.
			kept, err := orchestrator.ReadRecord(filepath.Join(fx.out, rec.RunID, "run.json"))
			if err != nil || kept.Status != rec.Status {
				t.Errorf("run.json: status %q, err %v; want %q", kept.Status, err, rec.Status)
			}
		})
	}
}

func plain(script string) func(*testing.T) string {
	return func(*testing.T) string { return script }
}

// Claim: a blocking finding holds the release with exit code 3, judging
// the run again changes nothing by itself, and a suppression that security
// added to the registry lets "seamline gate" pass the same run.
func TestABlockingFindingFailsUntilItIsSuppressed(t *testing.T) {
	t.Parallel()
	reg := testRegistry(findingScript(t), enforce())
	fx := newFixture(t, reg)

	got := fx.scan(t)
	rec := got.record(t)
	if got.code != 3 || rec.Gate == nil || rec.Gate.Decision != gate.Fail || !rec.Gate.BlocksRelease || rec.Findings != 1 {
		t.Fatalf("run: exit %d, findings %d, gate %+v; want exit 3 and a blocking fail\nstderr: %s", got.code, rec.Findings, rec.Gate, got.stderr)
	}
	runDir := filepath.Join(fx.out, rec.RunID)

	again := fx.regate(t, runDir)
	if d := again.decision(t); again.code != 3 || d.Decision != gate.Fail || len(d.Blocking) != 1 {
		t.Errorf("gate, nothing changed: exit %d, decision %+v; want exit 3 and the same fail", again.code, d)
	}

	app := reg.Apps["shop"]
	app.Gate = &gate.Policy{Mode: gate.Enforce, Suppressions: []gate.Suppression{{
		Fingerprint: exampleFingerprint, Reason: "accepted for one release", ApprovedBy: "security-reviewer",
		Expires: time.Now().AddDate(0, 0, 30).Format("2006-01-02"),
	}}}
	reg.Apps["shop"] = app
	fx.setRegistry(t, reg)

	passed := fx.regate(t, runDir)
	if d := passed.decision(t); passed.code != 0 || d.Decision != gate.Pass || len(d.Suppressed) != 1 || d.BlocksRelease {
		t.Errorf("gate, finding suppressed: exit %d, decision %+v; want exit 0 and a pass\nstderr: %s", passed.code, d, passed.stderr)
	}
	// The decision is accepted only once it is recorded with the run.
	if _, err := os.Stat(filepath.Join(runDir, "gate.json")); err != nil {
		t.Errorf("gate.json was not written beside the run: %v", err)
	}
}

// Claim: a first OpenAPI document nobody has approved sends the release to
// review with exit code 4, and security's approval of that document lets
// "seamline gate" pass the same run.
func TestAnUnapprovedDocumentIsReviewUntilApproved(t *testing.T) {
	t.Parallel()
	reg := testRegistry(okScript, enforce())
	fx := newFixture(t, reg)
	doc := []byte(`{"openapi":"3.0.0","paths":{}}`)
	docFile := filepath.Join(fx.dir, "openapi.json")
	if err := os.WriteFile(docFile, doc, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(doc)

	got := fx.scan(t, "-openapi", docFile)
	rec := got.record(t)
	if got.code != 4 || rec.Gate == nil || rec.Gate.Decision != gate.Review || !rec.Gate.BlocksRelease {
		t.Fatalf("run: exit %d, gate %+v; want exit 4 and a review\nstderr: %s", got.code, rec.Gate, got.stderr)
	}
	if rec.Gate.Intent.DocumentSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("the gate judged document %s, not the one given with -openapi", rec.Gate.Intent.DocumentSHA256)
	}

	app := reg.Apps["shop"]
	app.Gate = &gate.Policy{Mode: gate.Enforce, IntentApprovals: []gate.IntentApproval{{
		DocumentSHA256: hex.EncodeToString(sum[:]), ApprovedBy: "security-reviewer", Reason: "first declaration read",
	}}}
	reg.Apps["shop"] = app
	fx.setRegistry(t, reg)

	passed := fx.regate(t, filepath.Join(fx.out, rec.RunID))
	if d := passed.decision(t); passed.code != 0 || d.Decision != gate.Pass || !d.Intent.Accepted {
		t.Errorf("gate, document approved: exit %d, decision %+v; want exit 0 and a pass\nstderr: %s", passed.code, d, passed.stderr)
	}
}

// Claim: the signing key may come from $SEAMLINE_TICKET_KEY_FILE instead
// of -key, and -profile chooses a profile other than the default.
func TestRunTakesTheKeyFromTheEnvironment(t *testing.T) {
	t.Parallel()
	reg := testRegistry(okScript, nil)
	app := reg.Apps["shop"]
	app.Profiles["deep"] = orchestrator.Profile{Plugins: []string{"fake"}, MaxRequests: 20, MaxMinutes: 1}
	fx := newFixture(t, reg)
	got := invocation{env: []string{"SEAMLINE_TICKET_KEY_FILE=" + fx.key}}.run(t, "run", "-registry", fx.registry,
		"-app", "shop", "-version", "1.2.3", "-commit", "0123456789abcdef", "-env", "staging", "-profile", "deep",
		"-out", fx.out, "-state", fx.state)
	if rec := got.record(t); got.code != 0 || rec.Status != orchestrator.StatusComplete || rec.Release.Profile != "deep" {
		t.Errorf("exit %d, status %q, profile %q; want 0, complete, deep\nstderr: %s", got.code, rec.Status, rec.Release.Profile, got.stderr)
	}
}

// Claim: run needs a registry, a key, an app and an environment. Without
// any one of them it prints the usage text, exits 1 and scans nothing.
func TestRunRefusesAMissingFlag(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, testRegistry(okScript, nil))
	required := [][2]string{{"-registry", fx.registry}, {"-key", fx.key}, {"-app", "shop"}, {"-env", "staging"}}
	for _, missing := range required {
		t.Run("without "+missing[0], func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(t.TempDir(), "runs")
			args := []string{"run", "-version", "1.2.3", "-commit", "0123456789abcdef", "-out", out, "-state", fx.state}
			for _, flag := range required {
				if flag != missing {
					args = append(args, flag[0], flag[1])
				}
			}
			seamline(t, args...).refused(t, "run without "+missing[0], usageText)
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Errorf("a run directory was created without %s (stat: %v)", missing[0], err)
			}
		})
	}
}

// Claim: a run that cannot start is exit code 1 with the reason on stderr
// and no record on stdout, so a pipeline never reads a result from it.
func TestRunsThatCannotStart(t *testing.T) {
	t.Parallel()
	fx := newFixture(t, testRegistry(okScript, nil))
	badKey := filepath.Join(fx.dir, "bad.key")
	if err := os.WriteFile(badKey, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badRegistry := filepath.Join(fx.dir, "bad-registry.json")
	if err := os.WriteFile(badRegistry, []byte(`{"proxy_url": "http://proxy.example.test:8080"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	release := []string{"-version", "1.2.3", "-commit", "0123456789abcdef", "-env", "staging", "-state", fx.state}
	for _, c := range []struct {
		name string
		args []string
		why  string
	}{
		{"registry file missing", []string{"-registry", filepath.Join(fx.dir, "no-such-registry.json"), "-key", fx.key, "-app", "shop"}, "no-such-registry.json"},
		{"registry does not validate", []string{"-registry", badRegistry, "-key", fx.key, "-app", "shop"}, "runner.kind"},
		{"key file missing", []string{"-registry", fx.registry, "-key", filepath.Join(fx.dir, "no-such.key"), "-app", "shop"}, "ticket signing key: "},
		{"key file is not a key", []string{"-registry", fx.registry, "-key", badKey, "-app", "shop"}, "not a seamline-ticket-private key"},
		{"app not in the registry", []string{"-registry", fx.registry, "-key", fx.key, "-app", "ledger"}, `app "ledger" is not in the registry`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(t.TempDir(), "runs")
			args := append([]string{"run", "-out", out}, append(release, c.args...)...)
			seamline(t, args...).refused(t, c.name, c.why)
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Errorf("a run directory was created (stat: %v)", err)
			}
		})
	}
}
