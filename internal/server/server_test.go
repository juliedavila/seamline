package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/oidc/oidctest"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/server"
	"github.com/juliedavila/seamline/internal/ticket"
)

const audience = "https://seamline.example.test"
const sha = "0123456789abcdef0123456789abcdef01234567"

// fakeRunner stands in for plugins: it writes a summary and exits cleanly,
// optionally waiting until the test lets it go.
type fakeRunner struct{ hold chan struct{} }

// panicNext makes the next plugin run panic, as a bug in a runner would.
var panicNext atomic.Bool

// lastMoment, when set, is called once by the next plugin job just before
// it finishes its work.
var lastMoment atomic.Pointer[func()]

func (fakeRunner) Paths(s orchestrator.Spec) orchestrator.Paths {
	return orchestrator.Paths{JobFile: s.JobFile, WorkDir: s.WorkDir, OpenAPI: s.OpenAPI}
}

func (f fakeRunner) Run(ctx context.Context, s orchestrator.Spec) (int, error) {
	if panicNext.CompareAndSwap(true, false) {
		panic("runner bug")
	}
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	}
	if hook := lastMoment.Swap(nil); hook != nil {
		(*hook)()
	}
	out := filepath.Join(s.WorkDir, "out")
	_ = os.MkdirAll(out, 0o755)
	return 0, os.WriteFile(filepath.Join(out, "summary.json"), []byte(`{"plugin":"fake"}`), 0o644)
}

type rig struct {
	t    *testing.T
	ci   *oidctest.Server // stands in for the CI system's token issuer
	srv  *httptest.Server
	hold chan struct{}
	runs string // where run directories are created
	svc  *server.Server
	stop context.CancelFunc // what a shutdown signal does: cancels every run
}

func newRig(t *testing.T, hold bool, opts ...func(*orchestrator.Registry)) *rig {
	t.Helper()
	ci := oidctest.New("ci", "unused", "http://unused.example.test/cb", nil)
	t.Cleanup(ci.Close)
	_, priv, _ := ticket.GenerateKey()
	app := func(repoID string) orchestrator.App {
		return orchestrator.App{
			Environments: map[string]orchestrator.Environment{"staging": {BaseURL: "https://orders.example.test", Hosts: []string{"orders.example.test:443"}}},
			Profiles:     map[string]orchestrator.Profile{"release-fast": {Plugins: []string{"fake"}, MaxRequests: 10, MaxMinutes: 1}},
			Pipeline: &orchestrator.Pipeline{Issuer: ci.Issuer(), Audience: audience,
				Match: map[string][]string{"repository_id": {repoID}, "ref": {"refs/heads/main"}}},
		}
	}
	unbound := app("0")
	unbound.Pipeline = nil
	reg := orchestrator.Registry{
		ProxyURL: "http://proxy.example.test:8080", Runner: orchestrator.RunnerConfig{Kind: "exec"},
		Plugins: map[string]orchestrator.Plugin{"fake": {Command: []string{"unused"}}},
		Apps:    map[string]orchestrator.App{"orders-api": app("4242"), "payments-api": app("9999"), "unbound-api": unbound},
	}
	for _, opt := range opts {
		opt(&reg)
	}
	if err := reg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, ci: ci}
	var runner fakeRunner
	if hold {
		r.hold = make(chan struct{})
		runner.hold = r.hold
	}
	dir := t.TempDir()
	r.runs = filepath.Join(dir, "runs")
	base, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	r.stop = stop
	r.svc = &server.Server{Base: base, Orch: &orchestrator.Orchestrator{
		Registry: reg, Key: priv, Runner: runner, OutDir: filepath.Join(dir, "runs"), StateDir: filepath.Join(dir, "state")}}
	r.srv = httptest.NewServer(r.svc)
	t.Cleanup(r.srv.Close)
	return r
}

// token mints a workload token like a CI system would, with overrides.
func (r *rig) token(overrides map[string]any) string {
	claims := map[string]any{"aud": audience, "repository_id": "4242", "repository": "example/orders-api",
		"ref": "refs/heads/main", "sha": sha, "jti": time.Now().Format(time.RFC3339Nano), "workflow_ref": "example/orders-api/.github/workflows/release.yml@refs/heads/main"}
	for k, v := range overrides {
		claims[k] = v
	}
	return r.ci.MintClaims(claims, 5*time.Minute)
}

func (r *rig) submit(token string, req server.Request) (int, map[string]any) {
	r.t.Helper()
	body, _ := json.Marshal(req)
	status, out := r.do(http.MethodPost, "/v1/runs", token, body)
	if id, ok := out["run_id"].(string); ok && status == http.StatusAccepted {
		// Let every accepted run finish before the test's directories go.
		r.t.Cleanup(func() { r.wait(id) })
	}
	return status, out
}

func (r *rig) do(method, path, token string, body []byte) (int, map[string]any) {
	r.t.Helper()
	req, _ := http.NewRequest(method, r.srv.URL+path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (r *rig) wait(runID string) map[string]any {
	r.t.Helper()
	for i := 0; i < 100; i++ {
		status, out := r.do(http.MethodGet, "/v1/runs/"+runID, r.token(nil), nil)
		if status != http.StatusOK {
			r.t.Fatalf("status poll: %d %v", status, out)
		}
		if out["state"] == "finished" {
			return out["record"].(map[string]any)
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.t.Fatal("run did not finish")
	return nil
}

var good = server.Request{App: "orders-api", Version: "1.4.0", Commit: sha, Env: "staging"}

func TestABoundPipelineGetsAScan(t *testing.T) {
	r := newRig(t, false)
	status, out := r.submit(r.token(nil), good)
	if status != http.StatusAccepted || out["state"] != "running" {
		t.Fatalf("submit: %d %v", status, out)
	}
	rec := r.wait(out["run_id"].(string))
	if rec["status"] != "complete" {
		t.Fatalf("record: %v", rec)
	}
	rel := rec["release"].(map[string]any)
	by := rel["requested_by"].(map[string]any)
	if rel["commit"] != sha || by["repository_id"] != "4242" || by["ref"] != "refs/heads/main" || by["issuer"] != r.ci.Issuer() {
		t.Fatalf("release: %v", rel)
	}
	// Some issuers send identifiers as numbers.
	if status, out := r.submit(r.token(map[string]any{"repository_id": 4242}), good); status != http.StatusAccepted {
		t.Fatalf("numeric repository_id: %d %v", status, out)
	}
}

func TestRequestsThatAreRefused(t *testing.T) {
	r := newRig(t, false)
	other := oidctest.New("elsewhere", "unused", "http://unused.example.test/cb", nil)
	defer other.Close()
	with := func(k string, v any) string { return r.token(map[string]any{k: v}) }
	req := func(f func(*server.Request)) server.Request { q := good; f(&q); return q }
	cases := map[string]struct {
		token string
		req   server.Request
		want  int
	}{
		"no token":                        {"", good, 401},
		"not a token":                     {"hello", good, 401},
		"token for another service":       {with("aud", "https://elsewhere.example.test"), good, 401},
		"token from another issuer":       {other.MintClaims(map[string]any{"aud": audience, "repository_id": "4242", "ref": "refs/heads/main", "sha": sha}, time.Minute), good, 401},
		"expired token":                   {r.ci.MintClaims(map[string]any{"aud": audience, "repository_id": "4242", "ref": "refs/heads/main", "sha": sha}, -time.Minute), good, 401},
		"another repository":              {with("repository_id", "5555"), good, 403},
		"same name, different ID":         {r.token(map[string]any{"repository_id": "5555", "repository": "example/orders-api"}), good, 403},
		"pull request ref":                {with("ref", "refs/pull/7/merge"), good, 403},
		"feature branch":                  {with("ref", "refs/heads/try-something"), good, 403},
		"token without the bound claim":   {r.ci.MintClaims(map[string]any{"aud": audience, "ref": "refs/heads/main", "sha": sha}, time.Minute), good, 403},
		"another team's app":              {r.token(nil), req(func(q *server.Request) { q.App = "payments-api" }), 403},
		"app with no binding":             {r.token(nil), req(func(q *server.Request) { q.App = "unbound-api" }), 403},
		"app that does not exist":         {r.token(nil), req(func(q *server.Request) { q.App = "nope" }), 403},
		"a commit the pipeline is not at": {r.token(nil), req(func(q *server.Request) { q.Commit = "ffffffffffffffffffffffffffffffffffffffff" }), 403},
	}
	for name, c := range cases {
		if status, out := r.submit(c.token, c.req); status != c.want {
			t.Errorf("%s: status %d %v, want %d", name, status, out, c.want)
		}
	}
	// None of that started a run.
	if entries, _ := os.ReadDir(r.runs); len(entries) != 0 {
		t.Fatal("a refused request left a run behind")
	}
}

func TestOneTokenOneRunAndOneRunAtATime(t *testing.T) {
	r := newRig(t, true)
	tok := r.token(nil)
	status, out := r.submit(tok, good)
	if status != http.StatusAccepted {
		t.Fatalf("first submit: %d %v", status, out)
	}
	runID := out["run_id"].(string)
	// The same token again is a replay.
	if status, _ := r.submit(tok, good); status != http.StatusConflict {
		t.Errorf("replayed token: status %d", status)
	}
	// A fresh token while the first run is in progress.
	if status, out := r.submit(r.token(nil), good); status != http.StatusConflict || !strings.Contains(out["error"].(string), runID) {
		t.Errorf("second run of the same app: %d %v", status, out)
	}
	if status, out := r.do(http.MethodGet, "/v1/runs/"+runID, r.token(nil), nil); status != 200 || out["state"] != "running" {
		t.Errorf("status while running: %d %v", status, out)
	}
	close(r.hold)
	r.wait(runID)
	// Once it finishes, the app can be scanned again.
	if status, _ := r.submit(r.token(nil), good); status != http.StatusAccepted {
		t.Errorf("run after the first finished: status %d", status)
	}
}

func TestOnlyTheBoundPipelineReadsARun(t *testing.T) {
	r := newRig(t, false)
	_, out := r.submit(r.token(nil), good)
	runID := out["run_id"].(string)
	r.wait(runID)
	for name, c := range map[string]struct {
		token string
		want  int
	}{
		"no token":           {"", 401},
		"another repository": {r.token(map[string]any{"repository_id": "9999"}), 403},
		"a pull request":     {r.token(map[string]any{"ref": "refs/pull/7/merge"}), 403},
	} {
		if status, _ := r.do(http.MethodGet, "/v1/runs/"+runID, c.token, nil); status != c.want {
			t.Errorf("%s: status %d, want %d", name, status, c.want)
		}
	}
	for _, id := range []string{"../../etc/passwd", "r20260101t000000-000000000000", "nope"} {
		if status, _ := r.do(http.MethodGet, "/v1/runs/"+id, r.token(nil), nil); status != http.StatusNotFound {
			t.Errorf("run ID %q: status %d", id, status)
		}
	}
}

func TestPipelineBindingsAreValidated(t *testing.T) {
	base := func() orchestrator.Registry {
		return orchestrator.Registry{ProxyURL: "http://proxy:8080", Runner: orchestrator.RunnerConfig{Kind: "exec"},
			Plugins: map[string]orchestrator.Plugin{"fake": {Command: []string{"true"}}},
			Apps: map[string]orchestrator.App{"a": {
				Environments: map[string]orchestrator.Environment{"staging": {BaseURL: "https://a.example.test", Hosts: []string{"a.example.test:443"}}},
				Profiles:     map[string]orchestrator.Profile{"release-fast": {Plugins: []string{"fake"}, MaxRequests: 1, MaxMinutes: 1}},
				Pipeline: &orchestrator.Pipeline{Issuer: orchestrator.GitHubIssuer, Audience: audience,
					Match: map[string][]string{"repository_id": {"1"}, "ref": {"refs/heads/main"}}},
			}}}
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*orchestrator.Pipeline){
		"no audience":          func(p *orchestrator.Pipeline) { p.Audience = "" },
		"no claims":            func(p *orchestrator.Pipeline) { p.Match = nil },
		"claim with no values": func(p *orchestrator.Pipeline) { p.Match["ref"] = nil },
		"GitHub bound by name only": func(p *orchestrator.Pipeline) {
			p.Match = map[string][]string{"repository": {"example/a"}, "ref": {"refs/heads/main"}}
		},
		"GitHub with any ref":      func(p *orchestrator.Pipeline) { p.Match = map[string][]string{"repository_id": {"1"}} },
		"issuer that is not a URL": func(p *orchestrator.Pipeline) { p.Issuer = "github" },
	} {
		reg := base()
		mutate(reg.Apps["a"].Pipeline)
		if err := reg.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Claim: the pipeline does not choose which plugins run. A profile is a
// list of plugins, so a pipeline gets the default profile, or one the
// harness has listed for it in the registry.
func TestAPipelineCannotPickItsOwnProfile(t *testing.T) {
	deep := func(allowed ...string) func(*orchestrator.Registry) {
		return func(g *orchestrator.Registry) {
			app := g.Apps["orders-api"]
			app.Profiles["release-deep"] = orchestrator.Profile{Plugins: []string{"fake"}, MaxRequests: 10, MaxMinutes: 1}
			app.Pipeline.Profiles = allowed
			g.Apps["orders-api"] = app
		}
	}
	ask := func(profile string) server.Request { q := good; q.Profile = profile; return q }

	r := newRig(t, false, deep())
	if status, out := r.submit(r.token(nil), ask("release-deep")); status != http.StatusForbidden {
		t.Fatalf("a profile the harness did not list: status %d %v", status, out)
	}
	if entries, _ := os.ReadDir(r.runs); len(entries) != 0 {
		t.Fatal("a refused profile left a run behind")
	}
	// Naming the default is the same as naming none.
	if status, out := r.submit(r.token(nil), ask(orchestrator.DefaultProfile)); status != http.StatusAccepted {
		t.Fatalf("the default profile, named: status %d %v", status, out)
	}

	r = newRig(t, false, deep("release-deep"))
	if status, out := r.submit(r.token(nil), ask("release-deep")); status != http.StatusAccepted {
		t.Fatalf("a profile the harness listed: status %d %v", status, out)
	}
}

// Claim: the pipeline bound to an app can stop one scan of it. The run ends
// as an error that names the request, the gate does not pass it, no other
// run is touched, and the app can be scanned again.
func TestABoundPipelineStopsOneScan(t *testing.T) {
	r := newRig(t, true)
	_, out := r.submit(r.token(nil), good)
	runID := out["run_id"].(string)
	other := server.Request{App: "payments-api", Version: "2.0.0", Commit: sha, Env: "staging"}
	payments := func() string { return r.token(map[string]any{"repository_id": "9999"}) }
	body, _ := json.Marshal(other)
	_, out = r.do(http.MethodPost, "/v1/runs", payments(), body)
	otherID := out["run_id"].(string)
	otherState := func() (string, any) {
		_, out := r.do(http.MethodGet, "/v1/runs/"+otherID, payments(), nil)
		rec, _ := out["record"].(map[string]any)
		return fmt.Sprint(out["state"]), rec["status"]
	}
	t.Cleanup(func() {
		for i := 0; i < 100; i++ {
			if state, _ := otherState(); state == "finished" {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})

	// Only the app's own pipeline may stop it, and only a real run.
	for name, c := range map[string]struct {
		token string
		want  int
	}{
		"no token":           {"", 401},
		"another repository": {r.token(map[string]any{"repository_id": "9999"}), 403},
		"a pull request":     {r.token(map[string]any{"ref": "refs/pull/7/merge"}), 403},
	} {
		if status, _ := r.do(http.MethodDelete, "/v1/runs/"+runID, c.token, nil); status != c.want {
			t.Errorf("%s: status %d, want %d", name, status, c.want)
		}
	}
	if status, _ := r.do(http.MethodDelete, "/v1/runs/r20260101t000000-000000000000", r.token(nil), nil); status != http.StatusNotFound {
		t.Errorf("stopping a run that does not exist: status %d", status)
	}
	if status, out := r.do(http.MethodGet, "/v1/runs/"+runID, r.token(nil), nil); status != 200 || out["state"] != "running" {
		t.Fatalf("a refused stop ended the run: %d %v", status, out)
	}

	status, out := r.do(http.MethodDelete, "/v1/runs/"+runID, r.token(map[string]any{"sub": "repo:example/orders-api:ref:refs/heads/main"}), nil)
	if status != http.StatusAccepted || out["state"] != "running" {
		t.Fatalf("stop: %d %v", status, out)
	}
	rec := r.wait(runID)
	problem, _ := rec["problem"].(string)
	if rec["status"] != "error" || !strings.Contains(problem, "stopped on request by repo:example/orders-api") {
		t.Errorf("stopped run: status %v, problem %q", rec["status"], problem)
	}
	onDisk, err := orchestrator.ReadRecord(filepath.Join(r.runs, runID, "run.json"))
	if err != nil || onDisk.Status != orchestrator.StatusError || onDisk.Problem != problem {
		t.Errorf("stored record: %v, status %q, problem %q", err, onDisk.Status, onDisk.Problem)
	}

	// The other app's run was not touched.
	if state, _ := otherState(); state != "running" {
		t.Errorf("the other run is %s", state)
	}
	// Stopping a finished run changes nothing and returns its record.
	status, out = r.do(http.MethodDelete, "/v1/runs/"+runID, r.token(nil), nil)
	if status != http.StatusOK || out["state"] != "finished" {
		t.Errorf("stopping a finished run: %d %v", status, out)
	}
	// The app is free to be scanned again.
	if status, _ := r.submit(r.token(nil), good); status != http.StatusAccepted {
		t.Errorf("run after the stop: status %d", status)
	}
	close(r.hold)
	for i := 0; ; i++ {
		state, status := otherState()
		if state == "finished" {
			if status != "complete" {
				t.Errorf("the other run finished as %v", status)
			}
			break
		}
		if i == 100 {
			t.Fatal("the other run did not finish")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Claim: a stop that arrives after the work is done does not turn a
// completed run into an error.
func TestAStopAfterTheWorkIsDoneChangesNothing(t *testing.T) {
	r := newRig(t, false)
	// The stop lands while the only plugin is finishing: too late to cut
	// anything short.
	var lateID atomic.Value
	started := make(chan struct{})
	hook := func() {
		<-started
		if status, _ := r.do(http.MethodDelete, "/v1/runs/"+lateID.Load().(string), r.token(nil), nil); status != http.StatusAccepted {
			t.Errorf("late stop: status %d", status)
		}
	}
	lastMoment.Store(&hook)
	_, out := r.submit(r.token(nil), good)
	lateID.Store(out["run_id"].(string))
	close(started)
	late := r.wait(out["run_id"].(string))
	if problem, _ := late["problem"].(string); late["status"] != "complete" || problem != "" {
		t.Errorf("a run stopped too late: status %v, problem %q", late["status"], problem)
	}

	_, out = r.submit(r.token(nil), good)
	runID := out["run_id"].(string)
	rec := r.wait(runID)
	if status, out := r.do(http.MethodDelete, "/v1/runs/"+runID, r.token(nil), nil); status != http.StatusOK || out["state"] != "finished" {
		t.Fatalf("stop after finish: %d %v", status, out)
	}
	if after := r.wait(runID); after["status"] != rec["status"] || after["status"] != "complete" {
		t.Errorf("status went from %v to %v", rec["status"], after["status"])
	}
}
