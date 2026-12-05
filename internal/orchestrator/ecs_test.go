package orchestrator_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/sigv4"
	"github.com/juliedavila/seamline/internal/testneed"
	"github.com/juliedavila/seamline/internal/ticket"
)

// fakeS3 serves the fake CLI's bucket directory over HTTP, and accepts a
// request only if its presigned URL is one the real signer would produce
// for that method and key and has not expired.
func fakeS3(t *testing.T, dir string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		q := r.URL.Query()
		at, err1 := time.Parse("20060102T150405Z", q.Get("X-Amz-Date"))
		secs, err2 := strconv.Atoi(q.Get("X-Amz-Expires"))
		want, err3 := sigv4.Presign(sigv4.Credentials{AccessKeyID: "AKIDFAKE", SecretAccessKey: "fakesecret", SessionToken: "faketoken"},
			sigv4.S3{Region: "eu-west-1", Bucket: bucket, Endpoint: srv.URL}, r.Method, key, at, time.Duration(secs)*time.Second)
		if err1 != nil || err2 != nil || err3 != nil || !strings.HasSuffix(want, "X-Amz-Signature="+q.Get("X-Amz-Signature")) ||
			time.Now().After(at.Add(time.Duration(secs)*time.Second)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		file := filepath.Join(dir, bucket, filepath.FromSlash(key))
		switch r.Method {
		case http.MethodGet:
			b, err := os.ReadFile(file)
			if err != nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(b)
		case http.MethodPut:
			// A test can make storage refuse uploads part-way through a task.
			if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "refuse-uploads")); err == nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			b, _ := io.ReadAll(r.Body)
			_ = os.MkdirAll(filepath.Dir(file), 0o755)
			_ = os.WriteFile(file, b, 0o644)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type ecsRig struct {
	orch  *orchestrator.Orchestrator
	state string
	s3    *httptest.Server
	rel   orchestrator.Release
}

// newECSRig wires the orchestrator to the ECS runner with only AWS faked.
// plugin is the body of a shell script standing in for the plugin image.
func newECSRig(t *testing.T, plugin string) *ecsRig {
	t.Helper()
	testneed.Tools(t, "bash", "jq")
	dir := t.TempDir()
	io := filepath.Join(dir, "seamline-io")
	build := exec.Command("go", "build", "-o", io, "./cmd/seamline-io")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build seamline-io: %s", out)
	}
	script := filepath.Join(dir, "plugin.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+plugin), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "aws")
	s3 := fakeS3(t, filepath.Join(state, "s3"))
	fake, _ := filepath.Abs("testdata/fake-aws.sh")
	t.Setenv("FAKE_AWS_STATE", state)
	t.Setenv("FAKE_IO", io)
	t.Setenv("FAKE_PLUGIN", script)

	cfg := orchestrator.RunnerConfig{Kind: "ecs", Region: "eu-west-1", Cluster: "seamline",
		Subnets: []string{"subnet-aaa", "subnet-bbb"}, SecurityGroups: []string{"sg-plugins"}, Bucket: "seamline-runs", Prefix: "transit"}
	reg := orchestrator.Registry{
		ProxyURL: "http://proxy.seamline.internal:8080", Runner: cfg,
		Plugins: map[string]orchestrator.Plugin{"fake": {TaskDefinition: "seamline-plugin-fake"}},
		Apps: map[string]orchestrator.App{"orders-api": {
			Environments: map[string]orchestrator.Environment{"staging": {BaseURL: "https://orders.example.test", Hosts: []string{"orders.example.test:443"}}},
			Profiles:     map[string]orchestrator.Profile{"release-fast": {Plugins: []string{"fake"}, MaxRequests: 10, MaxMinutes: 1}},
		}},
	}
	if err := reg.Validate(); err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "openapi.json")
	_ = os.WriteFile(doc, []byte(`{"openapi":"3.0.3","paths":{}}`), 0o644)
	_, priv, _ := ticket.GenerateKey()
	return &ecsRig{state: state, s3: s3,
		orch: &orchestrator.Orchestrator{Registry: reg, Key: priv, OutDir: filepath.Join(dir, "runs"),
			Runner: orchestrator.ECSRunner{Config: cfg, Binary: fake, S3Endpoint: s3.URL, Poll: 20 * time.Millisecond}},
		rel: orchestrator.Release{App: "orders-api", Version: "1.0.0", Commit: "abcdef1", Env: "staging", OpenAPIFile: doc}}
}

const writeSummary = `mkdir -p "$SEAMLINE_WORK/out/evidence/e1"
echo '{"plugin":"fake"}' > "$SEAMLINE_WORK/out/summary.json"
echo 'GET /' > "$SEAMLINE_WORK/out/evidence/e1/request.txt"
`

func TestECSRunnerEndToEnd(t *testing.T) {
	// The plugin checks what it was and was not given.
	r := newECSRig(t, writeSummary+`
grep -q '"job_id"' "$SEAMLINE_JOB" || exit 1
[ -f "$(dirname "$SEAMLINE_JOB")/openapi.json" ] || exit 1
case "$SEAMLINE_PROXY" in http://*:slt1.*@proxy.seamline.internal:8080) ;; *) exit 1 ;; esac
# No storage URL and no cloud credentials reach the plugin container.
env | grep -q -e SEAMLINE_IO -e AWS_ -e X-Amz && exit 1
exit 0
`)
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusComplete {
		log, _ := os.ReadFile(filepath.Join(r.state, "task.log"))
		t.Fatalf("record %+v\ntask log: %s", rec, log)
	}
	// The output came back through S3 into the run directory.
	if b, _ := os.ReadFile(filepath.Join(rec.Plugins[0].Dir, "work", "out", "evidence", "e1", "request.txt")); string(b) != "GET /\n" {
		t.Fatalf("evidence: %q", b)
	}
	base := filepath.Join(r.state, "s3", "seamline-runs", "transit", "jobs", rec.Plugins[0].JobID)
	for _, f := range []string{"in/job.json", "in/openapi.json", "out.tgz"} {
		if _, err := os.Stat(filepath.Join(base, f)); err != nil {
			t.Errorf("object %s: %v", f, err)
		}
	}

	// What each container was given.
	raw, _ := os.ReadFile(filepath.Join(r.state, "overrides.json"))
	var ov struct {
		Containers []struct {
			Name        string
			Environment []struct{ Name, Value string }
		} `json:"containerOverrides"`
	}
	if err := json.Unmarshal(raw, &ov); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]string{}
	for _, c := range ov.Containers {
		got[c.Name] = map[string]string{}
		for _, e := range c.Environment {
			got[c.Name][e.Name] = e.Value
		}
	}
	if got["plugin"]["SEAMLINE_JOB"] != "/seamline/in/job.json" || got["plugin"]["SEAMLINE_WORK"] != "/seamline/work" {
		t.Errorf("plugin environment: %v", got["plugin"])
	}
	for name := range got["plugin"] {
		if strings.HasPrefix(name, "SEAMLINE_IO") {
			t.Errorf("the plugin container was given %s", name)
		}
	}
	for _, helper := range []string{"fetch", "collect"} {
		if _, has := got[helper]["SEAMLINE_PROXY"]; has {
			t.Errorf("the %s container was given the job ticket", helper)
		}
	}
	if !strings.Contains(got["fetch"]["SEAMLINE_IO_JOB_URL"], "X-Amz-Signature=") || !strings.Contains(got["collect"]["SEAMLINE_IO_OUT_URL"], "/out.tgz?") {
		t.Errorf("helper URLs: %v %v", got["fetch"], got["collect"])
	}

	// Nothing secret went on a command line.
	calls, _ := os.ReadFile(filepath.Join(r.state, "calls.log"))
	for _, secret := range []string{"slt1.", "X-Amz-Signature", "fakesecret", "faketoken"} {
		if strings.Contains(string(calls), secret) {
			t.Errorf("the AWS CLI command line contains %q", secret)
		}
	}
	for _, want := range []string{"--launch-type FARGATE", "--task-definition seamline-plugin-fake", "--cluster seamline",
		"awsvpcConfiguration={subnets=[subnet-aaa,subnet-bbb],securityGroups=[sg-plugins],assignPublicIp=DISABLED}", "--region eu-west-1"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("AWS CLI calls lack %q", want)
		}
	}

	// The storage URLs are real signatures: without one, nothing is served.
	resp, err := http.Get(r.s3.URL + "/seamline-runs/transit/jobs/" + rec.Plugins[0].JobID + "/in/job.json")
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("unsigned read of the job file: %v %v", resp, err)
	}
	// And a URL for one object does not open another.
	other := strings.Replace(got["fetch"]["SEAMLINE_IO_JOB_URL"], "in/job.json", "out.tgz", 1)
	if resp, _ := http.Get(other); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a job-file URL read the output archive: %d", resp.StatusCode)
	}
}

func TestECSRunnerOutcomes(t *testing.T) {
	cases := map[string]struct {
		plugin  string
		mutate  func(*ecsRig)
		status  string
		problem string
	}{
		"partial":          {writeSummary + "exit 2\n", nil, orchestrator.StatusPartial, "stopped early"},
		"plugin failure":   {writeSummary + "exit 1\n", nil, orchestrator.StatusError, "exit code 1"},
		"no output at all": {"exit 0\n", nil, orchestrator.StatusError, "no summary"},
		"task cannot start": {writeSummary, func(r *ecsRig) {
			r.orch.Registry.Plugins["fake"] = orchestrator.Plugin{TaskDefinition: "no-such-task-definition"}
		}, orchestrator.StatusError, "MISSING"},
		"no task definition": {writeSummary, func(r *ecsRig) { r.orch.Registry.Plugins["fake"] = orchestrator.Plugin{} }, orchestrator.StatusError, "no task definition"},
		"fetch fails": {writeSummary, func(r *ecsRig) {
			// Storage is down by the time the task starts.
			r.s3.Close()
		}, orchestrator.StatusError, "could not fetch its job file"},
		"output cannot be sent back": {writeSummary, func(r *ecsRig) {
			// The plugin ran and exited 0, but its output never arrived:
			// that is an error, not a clean run with nothing found.
			_ = os.MkdirAll(r.state, 0o755)
			_ = os.WriteFile(filepath.Join(r.state, "refuse-uploads"), nil, 0o644)
		}, orchestrator.StatusError, "could not send back the plugin's output"},
	}
	for name, c := range cases {
		r := newECSRig(t, c.plugin)
		if c.mutate != nil {
			c.mutate(r)
		}
		rec, err := r.orch.Run(context.Background(), r.rel)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Status != c.status || !strings.Contains(rec.Problem+rec.Plugins[0].Problem, c.problem) {
			t.Errorf("%s: status %s, problem %q / %q", name, rec.Status, rec.Problem, rec.Plugins[0].Problem)
		}
	}
}

func TestECSRunnerStopsATaskThatOverruns(t *testing.T) {
	r := newECSRig(t, writeSummary)
	t.Setenv("FAKE_AWS_HANG", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rec, err := r.orch.Run(ctx, r.rel)
	if err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(filepath.Join(r.state, "calls.log"))
	if rec.Status != orchestrator.StatusError || !strings.Contains(string(calls), "ecs stop-task") {
		t.Fatalf("status %s; calls:\n%s", rec.Status, calls)
	}
}

func TestECSRegistryIsValidated(t *testing.T) {
	r := newECSRig(t, writeSummary)
	for name, mutate := range map[string]func(*orchestrator.RunnerConfig){
		"no region":          func(c *orchestrator.RunnerConfig) { c.Region = "" },
		"no cluster":         func(c *orchestrator.RunnerConfig) { c.Cluster = "" },
		"no bucket":          func(c *orchestrator.RunnerConfig) { c.Bucket = "" },
		"no subnets":         func(c *orchestrator.RunnerConfig) { c.Subnets = nil },
		"no security groups": func(c *orchestrator.RunnerConfig) { c.SecurityGroups = nil },
	} {
		reg := r.orch.Registry
		mutate(&reg.Runner)
		if err := reg.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
