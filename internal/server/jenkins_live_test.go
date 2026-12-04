package server_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Claim: the Jenkins shared-library step in examples/jenkins works on a real
// Jenkins. It starts a scan, waits for a decision when asked, fails the
// build when the harness refuses, and passes its arguments as environment
// variables, so an argument cannot run a command on the build agent.
//
// Opt-in, because it builds and runs a Jenkins in Docker:
//
//	SEAMLINE_LIVE_JENKINS=1 go test -run TestTheJenkinsStepOnARealJenkins ./internal/server
func TestTheJenkinsStepOnARealJenkins(t *testing.T) {
	if os.Getenv("SEAMLINE_LIVE_JENKINS") == "" {
		t.Skip("set SEAMLINE_LIVE_JENKINS=1 to run the step on a Jenkins in Docker")
	}
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	r := newReleaseRig(t)

	// The harness listens on loopback. Jenkins is in a container, so the
	// test also offers the harness on every interface for as long as it runs.
	target, _ := url.Parse(r.srv.URL)
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	relay := &http.Server{Handler: httputil.NewSingleHostReverseProxy(target), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = relay.Serve(ln) }()
	t.Cleanup(func() { _ = relay.Close() })
	harness := fmt.Sprintf("http://host.docker.internal:%d", ln.Addr().(*net.TCPAddr).Port)

	// The shared library as Jenkins expects it: a git repository.
	root, err := filepath.Abs("../../examples/jenkins")
	if err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	lib := filepath.Join(stage, "library")
	for _, dir := range []string{"vars", "resources"} {
		if out, err := exec.Command("sh", "-c", "mkdir -p \"$2\" && cp -R \"$1\" \"$2/\"", "sh", filepath.Join(root, dir), lib).CombinedOutput(); err != nil {
			t.Fatalf("copy %s: %v\n%s", dir, err, out)
		}
	}
	git := exec.Command("sh", "-c", "git init -q -b main && git add -A && git -c user.name=test -c user.email=test@example.test commit -q -m library")
	git.Dir = lib
	if out, err := git.CombinedOutput(); err != nil {
		t.Fatalf("git: %v\n%s", err, out)
	}
	token := r.ci.MintClaims(map[string]any{"aud": audience, "client_id": "ledger-deployer", "jti": "one-token-many-jobs"}, 20*time.Minute)
	if err := os.WriteFile(filepath.Join(stage, "token"), []byte(token), 0o644); err != nil {
		t.Fatal(err)
	}

	const image = "seamline-jenkins-test:local"
	// The build downloads Jenkins plugins, and that download fails now and
	// then. Try it three times before calling it a failure.
	for attempt := 1; ; attempt++ {
		out, err := exec.Command("docker", "build", "-q", "-t", image, filepath.Join(root, "test")).CombinedOutput()
		if err == nil {
			break
		}
		if attempt == 3 {
			t.Fatalf("docker build, three attempts: %v\n%s", err, out)
		}
		t.Logf("docker build attempt %d failed, trying again: %v", attempt, err)
		time.Sleep(10 * time.Second)
	}
	id := docker("create", "--add-host", "host.docker.internal:host-gateway", "-e", "HARNESS_URL="+harness,
		"-p", "127.0.0.1::8080", image)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	// Copied in, not mounted, so it works wherever Docker's daemon runs.
	docker("cp", stage+"/.", id+":/seamline-test")
	docker("start", id)
	// The copy belongs to whoever ran the test; Jenkins must be able to read it.
	docker("exec", "-u", "root", id, "chown", "-R", "jenkins:jenkins", "/seamline-test")
	port := docker("port", id, "8080/tcp")
	base := "http://" + strings.Split(port, "\n")[0]

	get := func(path string) (int, string) {
		resp, err := http.Get(base + path)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	// build waits for a job's first build and returns its result and console.
	build := func(job string) (string, string) {
		t.Helper()
		deadline := time.Now().Add(6 * time.Minute)
		for time.Now().Before(deadline) {
			if code, body := get("/job/" + job + "/1/api/json"); code == http.StatusOK {
				var b struct {
					Result   string `json:"result"`
					Building bool   `json:"building"`
				}
				if json.Unmarshal([]byte(body), &b) == nil && !b.Building && b.Result != "" {
					_, console := get("/job/" + job + "/1/consoleText")
					return b.Result, console
				}
			}
			time.Sleep(2 * time.Second)
		}
		t.Fatalf("job %s did not finish\n%s", job, docker("logs", "--tail", "40", id))
		return "", ""
	}

	for _, c := range []struct{ job, result, says string }{
		{"wait", "SUCCESS", "scan complete"},
		{"closed", "FAILURE", "the release record does not allow this scan"},
		{"inject", "FAILURE", "SEAMLINE_APP may hold only letters"},
		{"missing", "FAILURE", "seamlineScan: releaseId is required"},
		{"start", "SUCCESS", "started for release REL-1042"},
	} {
		result, console := build(c.job)
		if result != c.result || !strings.Contains(console, c.says) {
			t.Errorf("job %s: result %s, want %s saying %q\n%s", c.job, result, c.result, c.says, console)
		}
		if strings.Contains(console, token) {
			t.Errorf("job %s: the token is in the build log", c.job)
		}
		if c.job == "start" {
			run := strings.Fields(console[strings.Index(console, "run ")+4:])[0]
			r.finished(r.appToken(), run)
		}
	}
	if out, err := exec.Command("docker", "exec", id, "test", "-e", "/tmp/seamline-injected").CombinedOutput(); err == nil {
		t.Errorf("an argument ran a command on the build agent\n%s", out)
	}
}
