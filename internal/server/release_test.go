package server_test

import (
	"encoding/json"
	"errors"
	"github.com/juliedavila/seamline/internal/spec"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/releasesource"
	"github.com/juliedavila/seamline/internal/server"
)

// A pipeline whose CI system gives it no per-job identity. Its token is an
// application credential every job on its build server shares: it names the
// application and nothing about the job or the commit.
const recordCommit = "9d2f0c1e9d2f0c1e9d2f0c1e9d2f0c1e9d2f0c1e"

type releaseRig struct {
	*rig
	lookups atomic.Int32
	down    atomic.Bool
}

func newReleaseRig(t *testing.T) *releaseRig {
	t.Helper()
	rr := &releaseRig{}
	records := map[string]string{
		"/v1/releases/REL-1042": `{"status":"open","component":{"name":"ledger"},"artifact":{"commit":"` + recordCommit + `","version":"7.2.0"}}`,
		"/v1/releases/REL-1043": `{"status":"open","component":{"name":"ledger"},"artifact":{"commit":"` + recordCommit + `"}}`,
		"/v1/releases/REL-0900": `{"status":"closed","component":{"name":"ledger"},"artifact":{"commit":"` + recordCommit + `"}}`,
		"/v1/releases/REL-2000": `{"status":"open","component":{"name":"payments"},"artifact":{"commit":"` + recordCommit + `"}}`,
	}
	releases := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rr.lookups.Add(1)
		if rr.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer harness-read-only" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, ok := records[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(releases.Close)
	t.Setenv("RELEASES_TOKEN", "harness-read-only")
	rr.rig = newRig(t, false, func(reg *orchestrator.Registry) {
		reg.ReleaseSource = &releasesource.Config{URL: releases.URL + "/v1/releases/{id}", TokenEnv: "RELEASES_TOKEN",
			Fields:  releasesource.Fields{Component: "component.name", Commit: "artifact.commit", Version: "artifact.version"},
			Require: map[string][]string{"status": {"open"}}}
		app := reg.Apps["orders-api"]
		app.Pipeline = &orchestrator.Pipeline{Issuer: app.Pipeline.Issuer, Audience: audience,
			Match:      map[string][]string{"client_id": {"ledger-deployer"}},
			CommitFrom: orchestrator.CommitFromReleaseSource, ReleaseComponent: "ledger", Reveal: orchestrator.RevealDecision}
		reg.Apps["ledger-api"] = app
	})
	return rr
}

// appToken is the shared application credential: no commit, no job, and the
// same token for many requests.
func (r *releaseRig) appToken() string {
	return r.ci.MintClaims(map[string]any{"aud": audience, "client_id": "ledger-deployer", "jti": "one-token-many-jobs"}, 5*time.Minute)
}

// submit shadows the rig's: a run of this app is read with the app's token.
func (r *releaseRig) submit(token string, req server.Request) (int, map[string]any) {
	r.t.Helper()
	body, _ := json.Marshal(req)
	status, out := r.do(http.MethodPost, "/v1/runs", token, body)
	if id, ok := out["run_id"].(string); ok && status == http.StatusAccepted {
		reader := r.appToken()
		if req.App != "ledger-api" {
			reader = r.token(nil)
		}
		r.t.Cleanup(func() { r.finished(reader, id) })
	}
	return status, out
}

func (r *releaseRig) finished(token, runID string) map[string]any {
	r.t.Helper()
	for i := 0; i < 100; i++ {
		status, out := r.do(http.MethodGet, "/v1/runs/"+runID, token, nil)
		if status != http.StatusOK {
			r.t.Fatalf("status poll: %d %v", status, out)
		}
		if out["state"] == "finished" {
			// Whatever the test is about, the record the API returns
			// follows the run schema.
			if problems, err := spec.ValidateNamed("run", out["record"]); err != nil || len(problems) > 0 {
				r.t.Errorf("the API's record does not match spec/run.schema.json: %v %v", err, problems)
			}
			return out["record"].(map[string]any)
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.t.Fatal("run did not finish")
	return nil
}

func TestTheReleaseRecordDecidesWhatIsScanned(t *testing.T) {
	r := newReleaseRig(t)
	token := r.appToken()
	// The pipeline lies about everything it can: the harness believes the
	// release ID and nothing else.
	status, out := r.submit(token, server.Request{App: "ledger-api", Env: "staging", ReleaseID: "REL-1042",
		Commit: "0000000000000000000000000000000000000000", Version: "999"})
	if status != http.StatusAccepted {
		t.Fatalf("submit: %d %v", status, out)
	}
	runID := out["run_id"].(string)
	rec := r.finished(token, runID)
	rel := rec["release"].(map[string]any)
	if rel["commit"] != recordCommit || rel["version"] != "7.2.0" || rel["release_id"] != "REL-1042" {
		t.Fatalf("the run was not tied to the release record: %v", rel)
	}

	// The same token starts a second scan once the first is done: this
	// binding has no per-job token to hold to one run.
	if status, out := r.submit(token, server.Request{App: "ledger-api", Env: "staging", ReleaseID: "REL-1042"}); status != http.StatusAccepted {
		t.Fatalf("second scan with the same token: %d %v", status, out)
	}
}

func TestACallerThatCannotProveItsJobReadsOnlyTheDecision(t *testing.T) {
	r := newReleaseRig(t)
	token := r.appToken()
	_, out := r.submit(token, server.Request{App: "ledger-api", Env: "staging", ReleaseID: "REL-1042"})
	runID := out["run_id"].(string)
	rec := r.finished(token, runID)
	if rec["status"] != "complete" || rec["run_id"] != runID {
		t.Fatalf("the decision is missing: %v", rec)
	}
	if plugins := rec["plugins"].([]any); len(plugins) != 0 {
		t.Errorf("plugin results were revealed: %v", plugins)
	}
	for _, key := range []string{"findings_file", "canary", "deliveries", "problem"} {
		if v, ok := rec[key]; ok && v != "" && v != nil {
			t.Errorf("%s was revealed: %v", key, v)
		}
	}
	if _, ok := rec["release"].(map[string]any)["requested_by"]; ok {
		t.Error("the requester's token claims were revealed")
	}
	// The harness itself kept the whole record.
	full := readRecord(t, r.rig, runID)
	if len(full.Plugins) == 0 || full.Release.RequestedBy["client_id"] != "ledger-deployer" {
		t.Fatalf("the stored record is incomplete: %+v", full)
	}
}

func TestReleaseRequestsThatAreRefused(t *testing.T) {
	r := newReleaseRig(t)
	token := r.appToken()
	base := server.Request{App: "ledger-api", Env: "staging"}
	with := func(id string) server.Request { q := base; q.ReleaseID = id; return q }
	cases := []struct {
		name  string
		token string
		req   server.Request
		want  int
	}{
		{"no release ID", token, base, 400},
		{"a release ID that could change the lookup URL", token, with("../../admin"), 400},
		{"a release that does not exist", token, with("REL-4040"), 403},
		{"a release that is closed", token, with("REL-0900"), 403},
		{"a release of another component", token, with("REL-2000"), 403},
		{"another application's credential", r.ci.MintClaims(map[string]any{"aud": audience, "client_id": "someone-else"}, time.Minute), with("REL-1042"), 403},
		{"no token", "", with("REL-1042"), 401},
	}
	for _, c := range cases {
		if status, out := r.submit(c.token, c.req); status != c.want {
			t.Errorf("%s: status %d %v, want %d", c.name, status, out, c.want)
		}
	}
	// A caller that fails the binding never causes a lookup.
	before := r.lookups.Load()
	r.submit("", with("REL-1042"))
	r.submit(r.ci.MintClaims(map[string]any{"aud": audience, "client_id": "someone-else"}, time.Minute), with("REL-1042"))
	if r.lookups.Load() != before {
		t.Error("an unauthorized caller made the harness query the release system")
	}
	// An unreachable release system is an error to retry, never a scan of
	// whatever the pipeline claimed.
	r.down.Store(true)
	if status, out := r.submit(token, with("REL-1042")); status != http.StatusBadGateway {
		t.Errorf("release system down: status %d %v, want 502", status, out)
	}
}

func TestATokenBoundPipelineCannotSwitchToARelease(t *testing.T) {
	// orders-api is bound to a pipeline whose token names its commit. Adding
	// a release ID to its request changes nothing.
	r := newReleaseRig(t)
	req := good
	req.ReleaseID = "REL-1042"
	req.Commit = recordCommit
	if status, out := r.submit(r.token(nil), req); status != http.StatusForbidden {
		t.Fatalf("status %d %v, want 403", status, out)
	}
}

func TestReleaseSourceBindingsAreValidated(t *testing.T) {
	bind := func(change func(*orchestrator.Registry, *orchestrator.Pipeline)) error {
		reg := orchestrator.Registry{
			ProxyURL: "http://proxy.example.test:8080", Runner: orchestrator.RunnerConfig{Kind: "exec"},
			Plugins:       map[string]orchestrator.Plugin{"fake": {Command: []string{"unused"}}},
			ReleaseSource: &releasesource.Config{URL: "https://releases.example.test/v1/releases/{id}"},
		}
		p := &orchestrator.Pipeline{Issuer: "https://idp.example.test", Audience: audience,
			Match: map[string][]string{"client_id": {"ledger-deployer"}}, CommitFrom: orchestrator.CommitFromReleaseSource}
		change(&reg, p)
		reg.Apps = map[string]orchestrator.App{"ledger-api": {
			Environments: map[string]orchestrator.Environment{"staging": {BaseURL: "https://ledger.example.test", Hosts: []string{"ledger.example.test:443"}}},
			Profiles:     map[string]orchestrator.Profile{"release-fast": {Plugins: []string{"fake"}, MaxRequests: 10, MaxMinutes: 1}},
			Pipeline:     p}}
		return reg.Validate()
	}
	if err := bind(func(*orchestrator.Registry, *orchestrator.Pipeline) {}); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*orchestrator.Registry, *orchestrator.Pipeline){
		"no release source in the registry": func(r *orchestrator.Registry, _ *orchestrator.Pipeline) { r.ReleaseSource = nil },
		"a release source with no {id}": func(r *orchestrator.Registry, _ *orchestrator.Pipeline) {
			r.ReleaseSource.URL = "https://releases.example.test/"
		},
		"both a commit claim and a release": func(_ *orchestrator.Registry, p *orchestrator.Pipeline) { p.CommitClaim = "sha" },
		"an unknown commit_from":            func(_ *orchestrator.Registry, p *orchestrator.Pipeline) { p.CommitFrom = "request" },
		"an unknown reveal":                 func(_ *orchestrator.Registry, p *orchestrator.Pipeline) { p.Reveal = "everything" },
		"a GitHub pipeline weakened to a release": func(_ *orchestrator.Registry, p *orchestrator.Pipeline) {
			p.Issuer = orchestrator.GitHubIssuer
			p.Match = map[string][]string{"repository_id": {"4242"}, "ref": {"refs/heads/main"}}
		},
	}
	for name, change := range bad {
		if bind(change) == nil {
			t.Errorf("%s: the registry should be refused", name)
		}
	}
}

// readRecord reads a run's record as the harness stored it.
func readRecord(t *testing.T, r *rig, runID string) orchestrator.Record {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.runs, runID, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec orchestrator.Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

// requestScan runs the script a Jenkins job (or any CI job) would run.
func requestScan(t *testing.T, r *releaseRig, env map[string]string) (int, string) {
	t.Helper()
	for _, tool := range []string{"sh", "curl", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	script, err := filepath.Abs("../../examples/jenkins/resources/seamline/request-scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SEAMLINE_URL=" + r.srv.URL, "SEAMLINE_APP=ledger-api",
		"SEAMLINE_ENV=staging", "SEAMLINE_RELEASE_ID=REL-1042", "SEAMLINE_TOKEN=" + r.appToken(), "SEAMLINE_POLL_SECONDS=1"}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

func TestTheRequestScriptStartsAScanAndCanWaitForIt(t *testing.T) {
	r := newReleaseRig(t)
	// Waiting: the script's exit code is the scan's result.
	code, out := requestScan(t, r, map[string]string{"SEAMLINE_WAIT": "1"})
	if code != 0 || !strings.Contains(out, "scan complete") {
		t.Fatalf("wait: exit %d\n%s", code, out)
	}
	// Not waiting: it starts the scan and returns.
	code, out = requestScan(t, r, nil)
	if code != 0 || !strings.Contains(out, "started for release REL-1042") {
		t.Fatalf("start: exit %d\n%s", code, out)
	}
	id := strings.Fields(out[strings.Index(out, "run ")+4:])[0]
	r.t.Cleanup(func() { r.finished(r.appToken(), id) })
	r.finished(r.appToken(), id)

	// A refusal is a failure, with the harness's reason.
	code, out = requestScan(t, r, map[string]string{"SEAMLINE_RELEASE_ID": "REL-0900"})
	if code != 1 || !strings.Contains(out, "the release record does not allow this scan") {
		t.Fatalf("closed release: exit %d\n%s", code, out)
	}
	// So is a harness that cannot be reached: silence is not a start.
	code, out = requestScan(t, r, map[string]string{"SEAMLINE_URL": "http://127.0.0.1:1"})
	if code != 1 {
		t.Fatalf("unreachable harness: exit %d\n%s", code, out)
	}
	// A value that could break out of the request never leaves the job.
	before := r.lookups.Load()
	for _, bad := range []string{`x","app":"orders-api`, "a b", "$(id)"} {
		if code, out := requestScan(t, r, map[string]string{"SEAMLINE_RELEASE_ID": bad}); code != 64 {
			t.Errorf("release ID %q: exit %d\n%s", bad, code, out)
		}
	}
	if r.lookups.Load() != before {
		t.Error("a malformed release ID reached the harness")
	}
	// The token is not on curl's command line.
	raw, _ := os.ReadFile(script(t))
	if strings.Contains(string(raw), `-H "Authorization`) {
		t.Error("the script passes the token as a command-line argument")
	}
}

func script(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("../../examples/jenkins/resources/seamline/request-scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	return p
}
