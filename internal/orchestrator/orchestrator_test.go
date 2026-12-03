package orchestrator_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/broker"
	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/modeltest"
	"github.com/juliedavila/seamline/internal/oidc/oidctest"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/proxy"
	"github.com/juliedavila/seamline/internal/ticket"
)

var (
	buildOnce sync.Once
	binDir    string
	buildErr  error
)

// binaries builds the real plugin programs once, so the orchestrator starts
// them as separate processes the way it would in use.
func binaries(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		binDir, buildErr = os.MkdirTemp("", "seamline-bin")
		if buildErr != nil {
			return
		}
		for _, name := range []string{"plugin-canary", "plugin-persona-swap", "plugin-agent"} {
			cmd := exec.Command("go", "build", "-o", filepath.Join(binDir, name), "./cmd/"+name)
			cmd.Dir = "../.."
			if out, err := cmd.CombinedOutput(); err != nil {
				buildErr = &buildFailure{string(out)}
				return
			}
		}
	})
	if buildErr != nil {
		t.Fatalf("build plugins: %v", buildErr)
	}
	return binDir
}

type buildFailure struct{ out string }

func (b *buildFailure) Error() string { return b.out }

type rig struct {
	orch  *orchestrator.Orchestrator
	model *modeltest.Server // scripted model the agent plugin talks to
	idp   *oidctest.Server
	rel   orchestrator.Release
	out   string
}

// newRig stands up everything a run needs: a test realm, the broker, the
// demo API tied to that realm, and a proxy that accepts tickets only.
func newRig(t *testing.T, adminPassword string) *rig {
	t.Helper()
	bin := binaries(t)
	const redirect = "http://orders.example.test/callback"
	idp := oidctest.New("seamline-demo", "orders-web", redirect, map[string]oidctest.User{
		"alice": {Password: "pw-alice-0001", Roles: []string{"customer"}},
		"bob":   {Password: "pw-bob-0001", Roles: []string{"customer"}},
		"admin": {Password: "pw-admin-0001", Roles: []string{"admin"}},
	})
	t.Cleanup(idp.Close)
	app := httptest.NewServer(demoapi.NewWithIssuer(idp.Issuer(), "orders-web").Handler())
	t.Cleanup(app.Close)
	appURL, _ := url.Parse(app.URL)

	model := &modeltest.Server{Steps: modeltest.DemoScript()}
	modelSrv := httptest.NewServer(model)
	t.Cleanup(modelSrv.Close)
	modelURL, _ := url.Parse(modelSrv.URL)

	secrets := map[string]string{"MODEL_KEY": "sk-held-by-the-proxy", "CALLER": "proxy-to-broker-token-01", "PW_ALICE": "pw-alice-0001", "PW_BOB": "pw-bob-0001", "PW_ADMIN": adminPassword}
	lookup := func(k string) (string, bool) { v, ok := secrets[k]; return v, ok }
	b, err := broker.New(broker.Config{
		CallerTokenEnv: "CALLER", AllowedIssuers: []string{idp.Issuer()},
		Apps: map[string]broker.App{"orders-api": {Issuer: idp.Issuer(), ClientID: "orders-web", RedirectURI: redirect,
			Personas: map[string]broker.Identity{
				"customer_basic": {Username: "alice", PasswordEnv: "PW_ALICE"},
				"customer_other": {Username: "bob", PasswordEnv: "PW_BOB"},
				"admin":          {Username: "admin", PasswordEnv: "PW_ADMIN"},
			}}},
	}, nil, broker.Options{LookupEnv: lookup})
	if err != nil {
		t.Fatal(err)
	}
	brokerSrv := httptest.NewServer(b)
	t.Cleanup(brokerSrv.Close)

	pub, priv, _ := ticket.GenerateKey()
	p, err := proxy.NewWithOptions(proxy.Config{
		Broker: &proxy.BrokerConfig{URL: brokerSrv.URL, TokenEnv: "CALLER"}, AllowedIssuers: []string{idp.Issuer()},
		Services: map[string]proxy.Service{"model": {Host: modelURL.Host, Header: "x-api-key", ValueEnv: "MODEL_KEY",
			PathPrefixes: []string{"/v1/messages"}, AllowLoopback: true}},
		Tickets: &proxy.TicketConfig{MaxRequests: 1000, MaxServiceRequests: 100, Scopes: []proxy.TicketScope{{
			App: "orders-api", Env: "qa", Hosts: []string{appURL.Host}, Methods: []string{"GET", "HEAD", "OPTIONS", "POST"}, AllowLoopback: true,
			Services: []string{"model"}}}},
	}, nil, proxy.Options{LookupEnv: lookup, TicketKeys: []ed25519.PublicKey{pub}})
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(p)
	t.Cleanup(px.Close)

	work := t.TempDir()
	doc := filepath.Join(work, "openapi.json")
	if err := os.WriteFile(doc, demoapi.OpenAPI(), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := orchestrator.Registry{
		ProxyURL: px.URL, Runner: orchestrator.RunnerConfig{Kind: "exec"},
		Canary: orchestrator.Plugin{Command: []string{filepath.Join(bin, "plugin-canary")}, ReadOnly: true},
		Plugins: map[string]orchestrator.Plugin{
			"persona-swap": {Command: []string{filepath.Join(bin, "plugin-persona-swap")}, ReadOnly: true},
			"agent": {Command: []string{filepath.Join(bin, "plugin-agent")}, ReadOnly: true, Services: []string{"model"}, ServiceRequests: 40,
				Env: map[string]string{"SEAMLINE_MODEL_API": "anthropic", "SEAMLINE_MODEL_URL": modelSrv.URL, "SEAMLINE_MODEL": "scripted"}},
		},
		Apps: map[string]orchestrator.App{"orders-api": {
			Environments: map[string]orchestrator.Environment{"qa": {BaseURL: app.URL, Hosts: []string{appURL.Host}}},
			Personas:     []string{"customer_basic", "customer_other", "admin"}, CanaryPath: "/whoami",
			Methods:       []string{"GET", "HEAD", "OPTIONS", "POST"},
			AllowServices: []string{"model"},
			Profiles: map[string]orchestrator.Profile{
				"release-fast": {Plugins: []string{"persona-swap"}, MaxRequests: 500, MaxMinutes: 1},
				"release-deep": {Plugins: []string{"persona-swap", "agent"}, MaxRequests: 500, MaxMinutes: 1},
			},
		}},
	}
	if err := reg.Validate(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(work, "runs")
	return &rig{
		orch: &orchestrator.Orchestrator{Registry: reg, Key: priv, Runner: orchestrator.ExecRunner{}, OutDir: out},
		idp:  idp, out: out, model: model,
		rel: orchestrator.Release{App: "orders-api", Version: "1.0.0", Commit: "abcdef1", Env: "qa", OpenAPIFile: doc},
	}
}

// script registers a fake plugin written as a shell script.
func (r *rig) script(t *testing.T, name, body string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), name+".sh")
	if err := os.WriteFile(file, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	r.orch.Registry.Plugins[name] = orchestrator.Plugin{Command: []string{file}}
	app := r.orch.Registry.Apps["orders-api"]
	app.Profiles["release-fast"] = orchestrator.Profile{Plugins: []string{name}, MaxRequests: 50, MaxMinutes: 1}
}

func TestRunEndToEnd(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusComplete || rec.Findings != 2 {
		t.Fatalf("record: %+v", rec)
	}
	if rec.Canary == nil || rec.Canary.Status != orchestrator.StatusComplete {
		t.Fatalf("canary: %+v", rec.Canary)
	}
	if rec.CanaryAfter == nil || rec.CanaryAfter.Status != orchestrator.StatusComplete {
		t.Fatalf("sign-in check after the plugins: %+v", rec.CanaryAfter)
	}
	if len(rec.Plugins) != 1 || rec.Plugins[0].JobID != rec.RunID+"-persona-swap" || rec.Plugins[0].Findings != 2 {
		t.Fatalf("plugins: %+v", rec.Plugins)
	}
	// The run directory holds the record and the merged findings.
	raw, err := os.ReadFile(filepath.Join(r.out, rec.RunID, "run.json"))
	var saved orchestrator.Record
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.RunID != rec.RunID {
		t.Fatalf("run.json: %v", err)
	}
	findings, _ := os.ReadFile(rec.FindingsFile)
	if strings.Count(string(findings), "\n") != 2 || !strings.Contains(string(findings), rec.Plugins[0].JobID) {
		t.Fatalf("findings file: %s", findings)
	}
	// Nothing written to disk holds a ticket or a session.
	_ = filepath.WalkDir(r.out, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, _ := os.ReadFile(path)
		if strings.Contains(string(content), "slt1.") || strings.Contains(string(content), "eyJhbGciOiJSUzI1NiIs") {
			t.Errorf("%s contains a ticket or a session", path)
		}
		return nil
	})
}

func TestFailedSignInStopsTheRun(t *testing.T) {
	r := newRig(t, "the-wrong-password")
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusError || len(rec.Plugins) != 0 {
		t.Fatalf("expected an error and no plugins run, got %+v", rec)
	}
	if !strings.Contains(rec.Problem, "sign-in check failed") || !strings.Contains(rec.Problem, "admin") {
		t.Fatalf("problem: %q", rec.Problem)
	}
}

func TestPluginOutcomes(t *testing.T) {
	finding := func(job string) string {
		raw, err := os.ReadFile("../../spec/examples/finding.json")
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		doc["unmapped"].(map[string]any)["seamline"].(map[string]any)["job_id"] = job
		out, _ := json.Marshal(doc)
		return strings.ReplaceAll(string(out), "'", "")
	}
	const ok = `mkdir -p "$SEAMLINE_WORK/out"; echo '{"plugin":"fake"}' > "$SEAMLINE_WORK/out/summary.json"` + "\n"
	jobID := `$(sed -n 's/.*"job_id": "\(.*\)",/\1/p' "$SEAMLINE_JOB")`
	cases := map[string]struct {
		script   string
		status   string
		findings int
		problem  string
	}{
		"clean exit":            {ok, orchestrator.StatusComplete, 0, ""},
		"partial exit":          {ok + "exit 2\n", orchestrator.StatusPartial, 0, "stopped early"},
		"failure exit":          {ok + "exit 1\n", orchestrator.StatusError, 0, "exit code 1"},
		"crash with no summary": {"exit 0\n", orchestrator.StatusError, 0, "no summary"},
		"valid finding": {ok + `J=` + jobID + `; sed "s/JOBID/$J/" > "$SEAMLINE_WORK/out/findings.jsonl" <<'X'` + "\n" + finding("JOBID") + "\nX\n",
			orchestrator.StatusComplete, 1, ""},
		"finding for another job": {ok + `cat > "$SEAMLINE_WORK/out/findings.jsonl" <<'X'` + "\n" + finding("someone-elses-job") + "\nX\n",
			orchestrator.StatusError, 0, "not the job this plugin was given"},
		"finding that is not valid": {ok + `echo '{"title":"trust me"}' > "$SEAMLINE_WORK/out/findings.jsonl"` + "\n",
			orchestrator.StatusError, 0, "does not match the spec"},
		"inherits nothing from the caller": {ok + `[ -z "$SEAMLINE_TEST_AMBIENT" ] && [ -z "$HTTPS_PROXY" ] || exit 1` + "\n", orchestrator.StatusComplete, 0, ""},
		"is given a ticket, not a token":   {ok + `case "$SEAMLINE_PROXY" in *:slt1.*@*) ;; *) exit 1;; esac` + "\n", orchestrator.StatusComplete, 0, ""},
	}
	t.Setenv("SEAMLINE_TEST_AMBIENT", "leak")
	t.Setenv("HTTPS_PROXY", "http://ambient.example.test:3128")
	for name, c := range cases {
		r := newRig(t, "pw-admin-0001")
		r.script(t, "fake", c.script)
		rec, err := r.orch.Run(context.Background(), r.rel)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Status != c.status || rec.Findings != c.findings || !strings.Contains(rec.Problem+rec.Plugins[0].Problem, c.problem) {
			t.Errorf("%s: status %s findings %d problem %q / %q", name, rec.Status, rec.Findings, rec.Problem, rec.Plugins[0].Problem)
		}
	}
}

func TestAPluginThatOverrunsIsStopped(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.script(t, "fake", "sleep 30\n")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// The canary runs first and is quick; the fake plugin then hits the deadline.
	start := time.Now()
	rec, err := r.orch.Run(ctx, r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusError || time.Since(start) > 20*time.Second {
		t.Fatalf("status %s after %s", rec.Status, time.Since(start))
	}
}

func TestReleasesThatCannotStart(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	for name, mutate := range map[string]func(*orchestrator.Release){
		"unknown app":         func(rel *orchestrator.Release) { rel.App = "payments-api" },
		"production":          func(rel *orchestrator.Release) { rel.Env = "production" },
		"unknown environment": func(rel *orchestrator.Release) { rel.Env = "staging" },
		"unknown profile":     func(rel *orchestrator.Release) { rel.Profile = "everything" },
		"missing OpenAPI":     func(rel *orchestrator.Release) { rel.OpenAPIFile = "/no/such/file.json" },
		"short commit":        func(rel *orchestrator.Release) { rel.Commit = "abc" },
	} {
		rel := r.rel
		mutate(&rel)
		if _, err := r.orch.Run(context.Background(), rel); err == nil {
			t.Errorf("%s: the run started", name)
		}
	}
	if r.idp.Logins() != 0 {
		t.Fatal("a refused release still signed in")
	}
}

func TestRegistryIsValidated(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	base, _ := json.Marshal(r.orch.Registry)
	for name, mutate := range map[string]func(*orchestrator.Registry){
		"proxy URL with credentials": func(g *orchestrator.Registry) { g.ProxyURL = "http://job:token@proxy:8080" },
		"unknown runner":             func(g *orchestrator.Registry) { g.Runner.Kind = "ssh" },
		"docker without a network":   func(g *orchestrator.Registry) { g.Runner = orchestrator.RunnerConfig{Kind: "docker"} },
		"production environment": func(g *orchestrator.Registry) {
			g.Apps["orders-api"].Environments["prod"] = orchestrator.Environment{BaseURL: "https://orders.example.com", Hosts: []string{"orders.example.com:443"}}
		},
		"personas without a canary": func(g *orchestrator.Registry) { a := g.Apps["orders-api"]; a.CanaryPath = ""; g.Apps["orders-api"] = a },
		"profile with unknown plugin": func(g *orchestrator.Registry) {
			g.Apps["orders-api"].Profiles["release-fast"] = orchestrator.Profile{Plugins: []string{"nope"}, MaxRequests: 1, MaxMinutes: 1}
		},
	} {
		var g orchestrator.Registry
		_ = json.Unmarshal(base, &g)
		mutate(&g)
		if err := g.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDockerArgumentsNeverCarryTheTicket(t *testing.T) {
	s := orchestrator.Spec{JobID: "r1-nuclei", Plugin: orchestrator.Plugin{Image: "seamline-nuclei"},
		JobFile: "/runs/r1/nuclei/job.json", WorkDir: "/runs/r1/nuclei/work", OpenAPI: "/src/openapi.json",
		ProxyURL: "http://r1-nuclei:slt1.secret@proxy:8080", Env: map[string]string{"SEAMLINE_CANARY_PATH": "/whoami"}}
	args := strings.Join(orchestrator.DockerRunner{Network: "seamline_sandbox"}.Args(s), " ")
	for _, want := range []string{"--network seamline_sandbox", "--cap-drop ALL", "no-new-privileges", "--env SEAMLINE_PROXY ",
		"/runs/r1/nuclei/job.json:/etc/seamline/job.json:ro", "/src/openapi.json:/etc/seamline/openapi.json:ro",
		"--env SEAMLINE_JOB=/etc/seamline/job.json", "--env SEAMLINE_WORK=/work", "--env SEAMLINE_CANARY_PATH=/whoami"} {
		if !strings.Contains(args, want) {
			t.Errorf("docker arguments lack %q:\n%s", want, args)
		}
	}
	if strings.Contains(args, "slt1.") || strings.Contains(args, "--privileged") {
		t.Errorf("docker arguments expose the ticket or ask for privilege:\n%s", args)
	}
	if !strings.HasSuffix(args, " seamline-nuclei") {
		t.Errorf("image must come last:\n%s", args)
	}
}

// withGate gives the rig's app a gate policy and a state directory.
func (r *rig) withGate(t *testing.T, p gate.Policy) {
	t.Helper()
	app := r.orch.Registry.Apps["orders-api"]
	app.Gate = &p
	r.orch.Registry.Apps["orders-api"] = app
	r.orch.StateDir = filepath.Join(t.TempDir(), "state")
}

// widen rewrites the release's OpenAPI document so that customers are
// declared as allowed on the admin operation.
func (r *rig) widen(t *testing.T) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(demoapi.OpenAPI(), &doc); err != nil {
		t.Fatal(err)
	}
	op := doc["paths"].(map[string]any)["/admin/users"].(map[string]any)["get"].(map[string]any)
	op["x-seamline-allowed-personas"] = []string{"admin", "customer_basic", "customer_other"}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(r.rel.OpenAPIFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGateBlocksOnFindings(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Gate == nil || rec.Gate.Decision != gate.Fail || !rec.Gate.BlocksRelease || len(rec.Gate.Blocking) != 2 {
		t.Fatalf("gate: %+v", rec.Gate)
	}
	// The scan itself was fine; the release is what failed.
	if rec.Status != orchestrator.StatusComplete {
		t.Fatalf("status %s", rec.Status)
	}
}

// Claim: an app team cannot make a finding go away by editing the answer
// key. Declaring that customers may call the admin operation silences the
// plugin, and the gate catches the widened declaration instead.
func TestGateCatchesAFindingSilencedByWideningIntent(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	// Severity 5 only, so the remaining high finding does not decide the
	// outcome and the test isolates the intent check.
	r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5})
	ctx := context.Background()

	first, err := r.orch.Run(ctx, r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if first.Findings != 2 || first.Gate.Decision != gate.Pass || first.Gate.Intent.Baseline != "first" {
		t.Fatalf("first run: findings %d gate %+v", first.Findings, first.Gate)
	}

	r.widen(t)
	second, err := r.orch.Run(ctx, r.rel)
	if err != nil {
		t.Fatal(err)
	}
	// The plugin now believes the admin operation is open to customers.
	if second.Findings != 1 {
		t.Fatalf("expected the widened declaration to silence one finding, got %d", second.Findings)
	}
	g := second.Gate
	if g.Decision != gate.Review || !g.BlocksRelease || len(g.Intent.Widened) != 1 ||
		g.Intent.Widened[0].Operation != "GET /admin/users" || g.Intent.Baseline != "previous" {
		t.Fatalf("second run gate: %+v", g)
	}

	// Asking again does not help: the baseline did not move.
	third, _ := r.orch.Run(ctx, r.rel)
	if third.Gate.Decision != gate.Review {
		t.Fatalf("third run gate: %+v", third.Gate)
	}

	// Security approves that exact document; judging the same run again passes.
	app := r.orch.Registry.Apps["orders-api"]
	app.Gate.IntentApprovals = []gate.IntentApproval{{DocumentSHA256: g.Intent.DocumentSHA256, ApprovedBy: "security-lead", Reason: "support console"}}
	again, err := r.orch.Gate(second, filepath.Join(r.out, second.RunID), app)
	if err != nil || again.Decision != gate.Pass || again.Intent.ApprovedBy != "security-lead" {
		t.Fatalf("after approval: %+v %v", again, err)
	}
	// And the approved document is now the baseline.
	app.Gate.IntentApprovals = nil
	fourth, _ := r.orch.Run(ctx, r.rel)
	if fourth.Gate.Decision != gate.Pass || len(fourth.Gate.Intent.Widened) != 0 {
		t.Fatalf("fourth run gate: %+v", fourth.Gate)
	}
}

func TestFloorRuleCannotBeApprovedAway(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5,
		Floor: []gate.FloorRule{{PathPrefix: "/admin", Only: []string{"admin"}}}})
	r.widen(t)
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Gate.Decision != gate.Fail || len(rec.Gate.Intent.Floor) != 2 {
		t.Fatalf("gate: %+v", rec.Gate)
	}
	app := r.orch.Registry.Apps["orders-api"]
	app.Gate.IntentApprovals = []gate.IntentApproval{{DocumentSHA256: rec.Gate.Intent.DocumentSHA256, ApprovedBy: "security-lead", Reason: "x"}}
	again, _ := r.orch.Gate(rec, filepath.Join(r.out, rec.RunID), app)
	if again.Decision != gate.Fail {
		t.Fatalf("an approval overrode the floor: %+v", again)
	}
}

func TestGateOnAScanThatFailed(t *testing.T) {
	r := newRig(t, "the-wrong-password")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Gate == nil || rec.Gate.Decision != gate.Error || !rec.Gate.BlocksRelease {
		t.Fatalf("gate: %+v", rec.Gate)
	}
	// Warn mode reports the same and blocks nothing.
	r = newRig(t, "the-wrong-password")
	r.withGate(t, gate.Policy{Mode: gate.Warn})
	rec, _ = r.orch.Run(context.Background(), r.rel)
	if rec.Gate.Decision != gate.Error || rec.Gate.BlocksRelease {
		t.Fatalf("warn gate: %+v", rec.Gate)
	}
}

// The agent plugin as the orchestrator runs it: a separate process holding
// only a ticket, brokered sessions for its personas, and the model reached
// through the proxy. The flaw it confirms is the one persona-swap finds, so
// the gate counts one flaw seen by two plugins.
func TestAgentPluginThroughTheOrchestrator(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	rel := r.rel
	rel.Profile = "release-deep"
	rec, err := r.orch.Run(context.Background(), rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusComplete || len(rec.Plugins) != 2 || rec.Plugins[1].Plugin != "agent" || rec.Plugins[1].Findings != 2 {
		t.Fatalf("record: status %s problem %q plugins %+v", rec.Status, rec.Problem, rec.Plugins)
	}
	var sum struct {
		Rejected   int    `json:"rejected_findings"`
		ModelCalls int    `json:"model_calls"`
		Stopped    string `json:"stopped"`
	}
	if json.Unmarshal(rec.Plugins[1].Summary, &sum) != nil || sum.Rejected != 1 || sum.Stopped != "done" || sum.ModelCalls != r.model.Calls() {
		t.Fatalf("agent summary: %s", rec.Plugins[1].Summary)
	}
	// Two confirmed flaws block (persona-swap's two); the agent's confirmed
	// finding merges into one of them, and its opinion is only a warning.
	g := rec.Gate
	if g.Decision != gate.Fail || len(g.Blocking) != 2 || len(g.Warnings) != 1 {
		t.Fatalf("gate: %+v", g)
	}
	merged := false
	for _, f := range g.Blocking {
		if f.Correlation == "CWE-285|GET /admin/users|" && len(f.Plugins) == 2 {
			merged = true
		}
	}
	if !merged {
		t.Fatalf("the two plugins' reports of one flaw were not merged: %+v", g.Blocking)
	}
	if g.Warnings[0].Confirmed {
		t.Fatalf("the agent's unchecked claim was treated as confirmed: %+v", g.Warnings[0])
	}
	for _, h := range r.model.Headers {
		if h.Get("x-api-key") != "sk-held-by-the-proxy" {
			t.Fatalf("model call without the proxy's key: %v", h)
		}
	}
}

func TestAnAppMustAllowTheModelService(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	app := r.orch.Registry.Apps["orders-api"]
	app.AllowServices = nil
	r.orch.Registry.Apps["orders-api"] = app
	if err := r.orch.Registry.Validate(); err == nil || !strings.Contains(err.Error(), "does not allow") {
		t.Fatalf("a profile may run the agent against an app that does not allow the model service: %v", err)
	}
	// A plugin may not be handed its own proxy address or job file.
	r = newRig(t, "pw-admin-0001")
	p := r.orch.Registry.Plugins["agent"]
	p.Env = map[string]string{"SEAMLINE_PROXY": "http://elsewhere.example.test"}
	r.orch.Registry.Plugins["agent"] = p
	if err := r.orch.Registry.Validate(); err == nil {
		t.Fatal("the registry may override a plugin's proxy address")
	}
}

// Claim: a scan whose personas stop being able to sign in part-way is not
// a pass. The sign-in check runs again after the plugins, and a failure
// there makes the run an error.
func TestSessionsLostDuringTheScanAreAnError(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	r.script(t, "fake", `mkdir -p "$SEAMLINE_WORK/out"; echo '{}' > "$SEAMLINE_WORK/out/summary.json"`+"\n")
	// A sign-in check that passes the first time and fails the second, as
	// it would if the sessions were revoked while the plugins ran.
	marker := filepath.Join(t.TempDir(), "ran-once")
	check := filepath.Join(t.TempDir(), "canary.sh")
	body := "#!/bin/sh\n" + `mkdir -p "$SEAMLINE_WORK/out"` + "\n" +
		`if [ -e "` + marker + `" ]; then echo '{"problem":"admin was refused"}' > "$SEAMLINE_WORK/out/summary.json"; exit 1; fi` + "\n" +
		`touch "` + marker + `"; echo '{}' > "$SEAMLINE_WORK/out/summary.json"` + "\n"
	if err := os.WriteFile(check, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	r.orch.Registry.Canary = orchestrator.Plugin{Command: []string{check}, ReadOnly: true}

	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Canary == nil || rec.Canary.Status != orchestrator.StatusComplete || len(rec.Plugins) != 1 || rec.Plugins[0].Status != orchestrator.StatusComplete {
		t.Fatalf("the first check and the plugin should have passed: %+v %+v", rec.Canary, rec.Plugins)
	}
	if rec.CanaryAfter == nil || rec.CanaryAfter.Status != orchestrator.StatusError {
		t.Fatalf("second sign-in check: %+v", rec.CanaryAfter)
	}
	if rec.Status != orchestrator.StatusError || !strings.Contains(rec.Problem, "could no longer sign in") {
		t.Fatalf("status %s, problem %q", rec.Status, rec.Problem)
	}
	if rec.Gate.Decision != gate.Error || !rec.Gate.BlocksRelease {
		t.Fatalf("gate: %+v", rec.Gate)
	}
}
