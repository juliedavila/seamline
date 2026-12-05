package orchestrator

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/ticket"
)

// quietRunner stands in for a runner. It starts nothing: it keeps what it
// was asked to run and how long it was given, and leaves the output a test
// hands it.
type quietRunner struct {
	code      int
	leave     func(workDir string) // writes the plugin's output, if set
	panicWith any
	specs     []Spec
	deadlines []time.Time
}

func (q *quietRunner) Paths(s Spec) Paths { return Paths{s.JobFile, s.WorkDir, s.OpenAPI} }

func (q *quietRunner) Run(ctx context.Context, s Spec) (int, error) {
	if q.panicWith != nil {
		panic(q.panicWith)
	}
	deadline, _ := ctx.Deadline()
	q.specs, q.deadlines = append(q.specs, s), append(q.deadlines, deadline)
	if q.leave != nil {
		q.leave(s.WorkDir)
	}
	return q.code, nil
}

// slowStart is a quiet runner that asks for the ECS runner's startup
// allowance, as the ECS runner does.
type slowStart struct{ *quietRunner }

func (slowStart) StartupAllowance() time.Duration { return ECSRunner{}.StartupAllowance() }

// leaveSummary writes a plain summary into a plugin's work directory.
func leaveSummary(workDir string) {
	_ = os.MkdirAll(filepath.Join(workDir, "out"), 0o755)
	_ = os.WriteFile(filepath.Join(workDir, "out", "summary.json"), []byte(`{"plugin":"fake"}`), 0o644)
}

// quietOrchestrator returns an orchestrator for one app with one plugin and
// no personas, the key that verifies its tickets, and a release of the app.
func quietOrchestrator(t *testing.T, runner Runner) (*Orchestrator, ed25519.PublicKey, Release) {
	t.Helper()
	pub, priv, err := ticket.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	reg := Registry{
		ProxyURL: "http://proxy.example.test:8080", Runner: RunnerConfig{Kind: "exec"},
		Plugins: map[string]Plugin{"fake": {Command: []string{"/bin/fake"}}},
		Apps: map[string]App{"orders-api": {
			Environments: map[string]Environment{"qa": {BaseURL: "https://orders.example.test", Hosts: []string{"orders.example.test:443"}}},
			Methods:      []string{"GET", "POST"},
			Profiles:     map[string]Profile{"release-fast": {Plugins: []string{"fake"}, MaxRequests: 50, MaxMinutes: 2}},
		}},
	}
	if err := reg.Validate(); err != nil {
		t.Fatal(err)
	}
	o := &Orchestrator{Registry: reg, Key: priv, Runner: runner, OutDir: filepath.Join(t.TempDir(), "runs")}
	return o, pub, Release{App: "orders-api", Version: "1.0.0", Commit: "abcdef1", Env: "qa", Profile: "release-fast"}
}

// jobFor returns the parameters of a job in a fresh run directory.
func jobFor(t *testing.T, o *Orchestrator, rel Release) jobParams {
	t.Helper()
	app := o.Registry.Apps[rel.App]
	return jobParams{rel: rel, app: app, env: app.Environments[rel.Env], runDir: t.TempDir(), runID: "r20260101t000000-000000000000"}
}

// ticketIn reads and verifies the ticket a runner was handed in its proxy URL.
func ticketIn(t *testing.T, pub ed25519.PublicKey, s Spec) ticket.Claims {
	t.Helper()
	u, err := url.Parse(s.ProxyURL)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := u.User.Password()
	claims, err := ticket.Verify([]ed25519.PublicKey{pub}, tok, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

// Claim: a job that was never handed to the runner is recorded as an error
// with exit code -1, not a code a plugin could have exited with.
func TestAJobThatWasNeverStartedIsRecordedWithExitCodeMinusOne(t *testing.T) {
	runner := &quietRunner{leave: leaveSummary}
	o, _, rel := quietOrchestrator(t, runner)
	res := o.runJob(context.Background(), jobFor(t, o, rel), pluginJob{name: "../escape", plugin: o.Registry.Plugins["fake"], maxRequests: 50, maxMinutes: 2})
	if res.ExitCode != -1 || res.Status != StatusError || !strings.Contains(res.Problem, "not usable as a directory name") {
		t.Fatalf("result: %+v", res)
	}
	if len(runner.specs) != 0 {
		t.Fatal("a job with an unusable name was started")
	}
}

// Claim: a plugin gets its profile's minutes and thirty seconds of grace,
// and its ticket lasts one minute longer than that. A runner that needs
// time to start a plugin has that time added to both.
func TestAPluginsDeadlineAndTicketFollowItsProfilesMinutes(t *testing.T) {
	for name, c := range map[string]struct {
		runner    func(*quietRunner) Runner
		allowance time.Duration
	}{
		"a runner that starts at once":      {func(q *quietRunner) Runner { return q }, 0},
		"a runner with a startup allowance": {func(q *quietRunner) Runner { return slowStart{q} }, 5 * time.Minute},
	} {
		quiet := &quietRunner{leave: leaveSummary}
		o, pub, rel := quietOrchestrator(t, c.runner(quiet))
		before := time.Now()
		res := o.runJob(context.Background(), jobFor(t, o, rel), pluginJob{name: "fake", plugin: o.Registry.Plugins["fake"], maxRequests: 50, maxMinutes: 2})
		after := time.Now()
		if res.Status != StatusComplete || len(quiet.specs) != 1 {
			t.Fatalf("%s: result %+v", name, res)
		}
		// Two minutes and the grace period.
		const own = 2*time.Minute + 30*time.Second
		if got := quiet.specs[0].Timeout; got != own {
			t.Errorf("%s: the plugin's time limit is %s, want %s", name, got, own)
		}
		if d := quiet.deadlines[0]; d.Before(before.Add(own+c.allowance)) || d.After(after.Add(own+c.allowance)) {
			t.Errorf("%s: the run would be stopped %s after it began, want %s", name, d.Sub(before), own+c.allowance)
		}
		claims := ticketIn(t, pub, quiet.specs[0])
		if got, want := time.Duration(claims.Expires-claims.IssuedAt)*time.Second, own+c.allowance+time.Minute; got != want {
			t.Errorf("%s: the ticket lasts %s, want %s", name, got, want)
		}
	}
}

// Claim: a ticket allows the app's own methods only when neither the plugin
// nor the job is read-only. A read-only plugin, a read-only job, and an app
// that lists no methods all get GET, HEAD and OPTIONS and nothing else.
func TestATicketAllowsWritesOnlyWhenTheAppAndThePluginDo(t *testing.T) {
	readOnly := []string{"GET", "HEAD", "OPTIONS"}
	for name, c := range map[string]struct {
		appMethods []string
		plugin     Plugin
		job        pluginJob
		want       []string
	}{
		"an app with writes, a plugin that may write": {[]string{"GET", "POST"}, Plugin{}, pluginJob{}, []string{"GET", "POST"}},
		"a read-only plugin":                          {[]string{"GET", "POST"}, Plugin{ReadOnly: true}, pluginJob{}, readOnly},
		"a read-only job":                             {[]string{"GET", "POST"}, Plugin{}, pluginJob{readOnly: true}, readOnly},
		"an app that lists no methods":                {nil, Plugin{}, pluginJob{}, readOnly},
	} {
		o, pub, rel := quietOrchestrator(t, &quietRunner{})
		j := jobFor(t, o, rel)
		j.app.Methods = c.appMethods
		c.job.plugin, c.job.maxRequests = c.plugin, 7
		tok, err := o.signTicket(j, c.job, "job-1", time.Minute)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		claims, err := ticket.Verify([]ed25519.PublicKey{pub}, tok, time.Now(), time.Hour)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(claims.Methods, c.want) {
			t.Errorf("%s: the ticket allows %v, want %v", name, claims.Methods, c.want)
		}
		if claims.MaxRequests != 7 || claims.JobID != "job-1" || !reflect.DeepEqual(claims.Hosts, []string{"orders.example.test:443"}) {
			t.Errorf("%s: claims %+v", name, claims)
		}
	}
}

// Claim: a findings file with a bad line is refused by naming that line,
// counted from 1 with blank lines included.
func TestABadFindingIsReportedByItsLineNumber(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "out", "findings.jsonl"), []byte("\n\n{not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := collectFindings(dir, "job-1", nil); n != 0 || err == nil || err.Error() != "findings line 3 is not JSON" {
		t.Fatalf("%d finding(s), error %v", n, err)
	}
}

// Claim: a run is as good as its worst plugin, and its problem is the first
// failed plugin's, in the profile's order.
func TestARunsProblemIsItsFirstFailedPlugins(t *testing.T) {
	names := []string{"one", "two", "three", "four"}
	rec := Record{}
	rec.add(names, []PluginResult{
		{Plugin: "one", Status: StatusPartial, Findings: 1},
		{Plugin: "two", Status: StatusError, Problem: "exit code 1", Findings: 2},
		{Plugin: "three", Status: StatusError, Problem: "no summary"},
		{Plugin: "four", Status: StatusPartial, Findings: 4},
	})
	if rec.Status != StatusError || rec.Problem != "plugin two: exit code 1" || rec.Findings != 7 || len(rec.Plugins) != 4 {
		t.Fatalf("record: %+v", rec)
	}
	rec = Record{}
	rec.add(names[:2], []PluginResult{{Plugin: "one", Status: StatusComplete}, {Plugin: "two", Status: StatusPartial}})
	if rec.Status != StatusPartial || rec.Problem != "" {
		t.Fatalf("one partial plugin: %+v", rec)
	}
}

// Claim: a finished run leaves no scratch file in its directory. Each
// plugin's findings are in the one findings file and nowhere else.
func TestAFinishedRunLeavesNoScratchFilesBehind(t *testing.T) {
	o, _, rel := quietOrchestrator(t, &quietRunner{leave: leaveSummary})
	rec, err := o.Run(context.Background(), rel)
	if err != nil || rec.Status != StatusComplete {
		t.Fatalf("run: %+v, %v", rec, err)
	}
	entries, err := os.ReadDir(filepath.Join(o.OutDir, rec.RunID))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{"fake", "findings.jsonl", "run.json"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("the run directory holds %v, want %v", names, want)
	}
}

// Claim: a panic while a plugin runs is not swallowed. It reaches the
// caller, so a plugin whose runner crashed can never be recorded as a
// plugin that ran clean and found nothing.
func TestAPanicWhileAPluginRunsReachesTheCaller(t *testing.T) {
	o, _, rel := quietOrchestrator(t, &quietRunner{panicWith: "the runner broke"})
	var rec Record
	var raised any
	func() {
		defer func() { raised = recover() }()
		rec, _ = o.Run(context.Background(), rel)
	}()
	if raised != "the runner broke" {
		t.Fatalf("the panic was lost (got %v); the run was recorded as %q", raised, rec.Status)
	}
}

// Claim: a stamped build reports its commit when the revision has twelve
// characters or more, and a build with no version at all says "unknown".
func TestTheHarnessVersionAtItsEdges(t *testing.T) {
	if got := harnessVersion("0.1.2", "0123456789ab"); got != "0.1.2+0123456789ab" {
		t.Errorf("a revision of exactly 12 characters: %q", got)
	}
	if got := harnessVersion("0.1.2", "0123456789a"); got != "0.1.2" {
		t.Errorf("a revision of 11 characters: %q", got)
	}
	// A test binary has no version of its own and no commit recorded.
	info, ok := debug.ReadBuildInfo()
	if !ok || (info.Main.Version != "" && info.Main.Version != "(devel)") {
		t.Skip("this test binary carries a version")
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			t.Skip("this test binary carries a commit")
		}
	}
	if got := harnessVersion("", ""); got != "unknown" {
		t.Errorf("an unversioned build reports %q, want unknown", got)
	}
}

// Claim: a stop request is named as the problem only of a run it cut short.
// A run that finished before the request arrived keeps its own account.
func TestAStopRequestIsBlamedOnlyForARunThatFailed(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(&Stopped{By: "repo:orders"})
	failed := Record{Status: StatusError, Problem: "plugin fake: could not run to completion"}
	markStopped(ctx, &failed)
	if failed.Problem != "the scan was stopped on request by repo:orders before it finished" {
		t.Errorf("a run that was cut short: %q", failed.Problem)
	}
	for _, status := range []string{StatusComplete, StatusPartial} {
		done := Record{Status: status, Problem: "as it was"}
		markStopped(ctx, &done)
		if done.Problem != "as it was" {
			t.Errorf("a %s run was blamed on the stop request: %q", status, done.Problem)
		}
	}
	// A run that failed for another reason, with no stop request, keeps it.
	other := Record{Status: StatusError, Problem: "as it was"}
	markStopped(context.Background(), &other)
	if other.Problem != "as it was" {
		t.Errorf("no stop request: %q", other.Problem)
	}
}

// Claim: an output file of exactly the size limit is read, and one byte
// more is refused.
func TestAnOutputFileIsReadUpToItsSizeLimitAndNoFurther(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, size int) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(out, name), []byte(strings.Repeat("a", size)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("findings.jsonl", 64)
	f, err := openOutput(dir, "findings.jsonl", 64)
	if err != nil {
		t.Fatalf("a file of exactly the limit: %v", err)
	}
	f.Close()
	write("findings.jsonl", 65)
	if f, err := openOutput(dir, "findings.jsonl", 64); err == nil {
		f.Close()
		t.Fatal("a file one byte over the limit was opened")
	}

	// The same for a summary, at its real limit of 1 MiB.
	pad := maxSummaryBytes - len(`{"pad":""}`)
	summary := `{"pad":"` + strings.Repeat("a", pad) + `"}`
	if err := os.WriteFile(filepath.Join(out, "summary.json"), []byte(summary), 0o644); err != nil {
		t.Fatal(err)
	}
	if s, err := readSummary(dir); err != nil || len(s) != maxSummaryBytes {
		t.Fatalf("a summary of exactly the limit: %d bytes, %v", len(s), err)
	}
	if err := os.WriteFile(filepath.Join(out, "summary.json"), []byte(summary+" "), 0o644); err != nil {
		t.Fatal(err)
	}
	if s, err := readSummary(dir); err == nil || s != nil {
		t.Fatalf("a summary one byte over the limit was read (%d bytes)", len(s))
	}
}

// judgedRun writes a finished run with one confirmed finding and an OpenAPI
// document security has approved, and returns the orchestrator, the record,
// the run directory and the app with its gate policy.
func judgedRun(t *testing.T, status string) (*Orchestrator, Record, string, App) {
	t.Helper()
	o, _, rel := quietOrchestrator(t, &quietRunner{})
	o.StateDir = filepath.Join(t.TempDir(), "state")
	runDir := t.TempDir()
	raw, err := os.ReadFile("../../spec/examples/finding.json")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(strings.Fields(string(raw)), " ") + "\n"
	doc := []byte(`{"openapi":"3.0.3","paths":{}}`)
	for name, body := range map[string][]byte{"findings.jsonl": []byte(line), OpenAPICopy: doc} {
		if err := os.WriteFile(filepath.Join(runDir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sum := sha256.Sum256(doc)
	app := o.Registry.Apps[rel.App]
	app.Gate = &gate.Policy{Mode: gate.Enforce, IntentApprovals: []gate.IntentApproval{
		{DocumentSHA256: hex.EncodeToString(sum[:]), ApprovedBy: "security-lead", Reason: "first document"}}}
	rec := Record{SpecVersion: SpecVersion, RunID: "r20260101t000000-000000000000", Release: rel, Status: status, Findings: 1}
	return o, rec, runDir, app
}

// Claim: judging a run again remembers its flaws as first seen only when
// the scan itself can be trusted. A run that ended as an error teaches the
// harness nothing.
func TestRejudgingRemembersFlawsOnlyFromARunThatDidNotFail(t *testing.T) {
	for status, want := range map[string]int{StatusComplete: 1, StatusPartial: 1, StatusError: 0} {
		o, rec, runDir, app := judgedRun(t, status)
		d, _, err := o.Rejudge(context.Background(), rec, runDir, app)
		if err != nil || d == nil {
			t.Fatalf("%s: %+v, %v", status, d, err)
		}
		known, err := gate.Store{Dir: o.StateDir}.Known(rec.Release.App, rec.Release.Env)
		if err != nil || len(known) != want {
			t.Errorf("a run that ended %s left %d first sighting(s), want %d (%v)", status, len(known), want, err)
		}
	}
}

// Claim: when the accepted OpenAPI document cannot be saved as the new
// baseline, judging again says so. It does not report success.
func TestRejudgingReportsABaselineThatCouldNotBeSaved(t *testing.T) {
	o, rec, runDir, app := judgedRun(t, StatusComplete)
	d, _, err := o.Rejudge(context.Background(), rec, runDir, app)
	if err != nil || !d.Intent.Accepted {
		t.Fatalf("the approved document was not accepted: %+v, %v", d, err)
	}
	if baseline, err := (gate.Store{Dir: o.StateDir}).Baseline(rec.Release.App, rec.Release.Env); err != nil || len(baseline) == 0 {
		t.Fatalf("no baseline was saved: %v", err)
	}

	// The same run where the state directory cannot take the baseline: a
	// directory sits where the store writes it.
	o, rec, runDir, app = judgedRun(t, StatusComplete)
	blocked := filepath.Join(o.StateDir, rec.Release.App, rec.Release.Env, "intent-baseline.json.tmp")
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	d, _, err = o.Rejudge(context.Background(), rec, runDir, app)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a baseline that could not be saved went unreported: %+v, %v", d, err)
	}
}
