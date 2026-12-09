package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/oidc/oidctest"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

const (
	serveAudience = "https://seamline.example.test"
	serveCommit   = "0123456789abcdef0123456789abcdef01234567"
)

// service is `seamline serve`, started as its own process the way an
// operator starts it, with the app shop bound to a test pipeline, a gate
// that enforces, and one plugin that does nothing and exits cleanly.
type service struct {
	t      *testing.T
	ci     *oidctest.Server
	url    string
	cmd    *exec.Cmd
	exited chan error
	log    syncBuffer // what the service wrote to standard error
}

func startService(t *testing.T) *service {
	t.Helper()
	s := &service{t: t, ci: oidctest.New("ci", "unused", "http://unused.example.test/cb", nil), exited: make(chan error, 1)}
	t.Cleanup(s.ci.Close)

	reg := testRegistry(okScript, nil)
	app := shopApp()
	app.Gate = enforce()
	app.Pipeline = &orchestrator.Pipeline{Issuer: s.ci.Issuer(), Audience: serveAudience,
		Match: map[string][]string{"repository_id": {"4242"}, "ref": {"refs/heads/main"}}}
	reg.Apps["shop"] = app
	fx := newFixture(t, reg)

	// A port nothing else holds: taken, noted and given back.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	s.url = "http://" + addr

	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	t.Cleanup(cancel)
	s.cmd = exec.CommandContext(ctx, os.Args[0], fx.serveArgs("-listen", addr)...)
	s.cmd.Env = childEnv()
	s.cmd.Dir = fx.dir
	s.cmd.WaitDelay = time.Second
	s.cmd.Stderr = &s.log
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { s.exited <- s.cmd.Wait() }()
	t.Cleanup(func() { _ = s.cmd.Process.Kill() })

	client := &http.Client{Timeout: 2 * time.Second}
	s.until("the service to answer", func() bool {
		resp, err := client.Get(s.url + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	return s
}

// until waits for a condition, and gives up when the service exits.
func (s *service) until(what string, cond func() bool) {
	s.t.Helper()
	deadline := time.After(waitLimit / 2)
	for !cond() {
		select {
		case err := <-s.exited:
			s.t.Fatalf("waiting for %s: the service exited (%v)\nstderr: %s", what, err, s.log.String())
		case <-deadline:
			s.t.Fatalf("waiting for %s: gave up\nstderr: %s", what, s.log.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// call sends one request as the bound pipeline and returns the answer.
func (s *service) call(method, path string, body []byte) (int, map[string]any) {
	s.t.Helper()
	token := s.ci.MintClaims(map[string]any{"aud": serveAudience, "repository_id": "4242", "ref": "refs/heads/main",
		"sha": serveCommit, "jti": time.Now().Format(time.RFC3339Nano)}, 5*time.Minute)
	req, err := http.NewRequest(method, s.url+path, bytes.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// scan has the service scan one release, waits for it and returns the run's ID.
func (s *service) scan() string {
	s.t.Helper()
	body := `{"app":"shop","version":"1.4.0","commit":"` + serveCommit + `","env":"staging"}`
	status, out := s.call(http.MethodPost, "/v1/runs", []byte(body))
	runID, _ := out["run_id"].(string)
	if status != http.StatusAccepted || runID == "" {
		s.t.Fatalf("the scan was not accepted: %d %v", status, out)
	}
	s.until("the run to finish", func() bool {
		_, out := s.call(http.MethodGet, "/v1/runs/"+runID, nil)
		return out["state"] == "finished"
	})
	return runID
}

// stop ends the service as a deployment would and returns its log, one
// JSON object per line. A line that is not JSON fails the test. The log is
// whole only once the process has gone.
func (s *service) stop() []map[string]any {
	s.t.Helper()
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		s.t.Fatal(err)
	}
	select {
	case err := <-s.exited:
		if err != nil {
			s.t.Errorf("stopped with %v, want exit code 0\nstderr: %s", err, s.log.String())
		}
	case <-time.After(waitLimit / 2):
		s.t.Fatalf("the service did not stop on SIGTERM\nstderr: %s", s.log.String())
	}
	var out []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(s.log.String()), "\n") {
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			s.t.Fatalf("the service wrote a log line that is not JSON: %s", raw)
		}
		out = append(out, line)
	}
	return out
}

// Claim: the service that operators run says what stage each run has
// reached, in its own log, under the run's ID. The orchestrator's tests
// show what the lines hold; this one shows that `seamline serve` writes
// them at all, and writes nothing that is not JSON.
func TestServeLogsTheStagesOfARun(t *testing.T) {
	t.Parallel()
	s := startService(t)
	runID := s.scan()
	seen := map[string]bool{}
	for _, line := range s.stop() {
		if line["run"] == runID {
			event, _ := line["event"].(string)
			seen[event] = true
		}
	}
	for _, event := range []string{"accepted", "plugin_started", "plugin_finished", "gate_decided", "finished"} {
		if !seen[event] {
			t.Errorf("the service's log has no %q line for run %s; it has %v", event, runID, seen)
		}
	}
}
