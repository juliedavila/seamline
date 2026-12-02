package sink

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const secret = "webhook-signing-secret-01"

func env(k string) (string, bool) {
	if k == "HOOK_SECRET" {
		return secret, true
	}
	return "", false
}

// fakeAWS writes a stand-in AWS CLI that keeps S3 in a directory and SQS
// messages in files, and logs how it was called.
func fakeAWS(t *testing.T) (binary, state string) {
	t.Helper()
	state = t.TempDir()
	binary = filepath.Join(t.TempDir(), "aws")
	script := `#!/usr/bin/env bash
set -euo pipefail
state="` + state + `"
echo "$*" >> "$state/calls.log"
case "$1 $2" in
"s3 cp")
  dst="$state/s3/${4#s3://}"; mkdir -p "$(dirname "$dst")"
  case " $* " in *" --recursive "*) cp -r "$3" "$dst" ;; *) cp "$3" "$dst" ;; esac ;;
"sqs send-message")
  while [ $# -gt 0 ]; do [ "$1" = "--message-body" ] && cp "${2#file://}" "$state/sqs-message.json"; shift; done ;;
*) echo "unexpected: $*" >&2; exit 64 ;;
esac
[ -z "${FAKE_AWS_FAIL:-}" ] || { echo "AccessDenied" >&2; exit 254; }
`
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary, state
}

func testRun(t *testing.T) Run {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "run.json"), []byte(`{"run_id":"r1"}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "findings.jsonl"), []byte("{}\n"), 0o644)
	ev := filepath.Join(dir, "persona-swap", "evidence", "abc")
	_ = os.MkdirAll(ev, 0o755)
	_ = os.WriteFile(filepath.Join(ev, "request.txt"), []byte("GET /"), 0o644)
	return Run{RunID: "r20261202t101500-0123456789ab", App: "orders-api", Env: "staging",
		Finished: time.Date(2026, 12, 2, 10, 15, 0, 0, time.UTC),
		Files: map[string]string{"run.json": filepath.Join(dir, "run.json"), "findings.jsonl": filepath.Join(dir, "findings.jsonl"),
			"gate.json": filepath.Join(dir, "gate.json")}, // not there: skipped
		Evidence: map[string]string{"persona-swap": filepath.Join(dir, "persona-swap", "evidence")},
		Event: func(stored []string) ([]byte, error) {
			return json.Marshal(map[string]any{"type": "seamline.run.finished", "stored": stored})
		}}
}

type hook struct {
	mu       sync.Mutex
	bodies   [][]byte
	headers  []http.Header
	statuses []int // answers to give, in order; then 200
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.bodies, h.headers = append(h.bodies, body), append(h.headers, r.Header.Clone())
	status := http.StatusOK
	if len(h.statuses) > 0 {
		status, h.statuses = h.statuses[0], h.statuses[1:]
	}
	h.mu.Unlock()
	w.WriteHeader(status)
}

func TestS3ThenEvents(t *testing.T) {
	aws, state := fakeAWS(t)
	h := &hook{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	sinks := []Config{
		{Kind: "webhook", URL: srv.URL + "/hooks/seamline?token=abc", SecretEnv: "HOOK_SECRET"},
		{Kind: "sqs", QueueURL: "https://sqs.eu-west-1.amazonaws.com/123456789012/seamline-runs", Region: "eu-west-1"},
		{Kind: "s3", Bucket: "findings", Prefix: "/seamline/", Region: "eu-west-1", IncludeEvidence: true},
	}
	out := Deliver(context.Background(), sinks, testRun(t), Options{AWS: aws, LookupEnv: env})
	for _, d := range out {
		if !d.OK {
			t.Fatalf("delivery failed: %+v", d)
		}
	}
	// Files land under a key laid out for querying.
	base := "seamline/app=orders-api/env=staging/date=2026-12-02/run=r20261202t101500-0123456789ab"
	if out[2].Location != "s3://findings/"+base {
		t.Fatalf("location %q", out[2].Location)
	}
	for _, f := range []string{"run.json", "findings.jsonl", "evidence/persona-swap/abc/request.txt"} {
		if _, err := os.Stat(filepath.Join(state, "s3", "findings", base, f)); err != nil {
			t.Errorf("object %s: %v", f, err)
		}
	}
	// Storage went first, so both events say where the files are.
	var sqs struct{ Stored []string }
	raw, _ := os.ReadFile(filepath.Join(state, "sqs-message.json"))
	if json.Unmarshal(raw, &sqs) != nil || len(sqs.Stored) != 1 || sqs.Stored[0] != out[2].Location {
		t.Fatalf("sqs event: %s", raw)
	}
	if !strings.Contains(string(h.bodies[0]), out[2].Location) {
		t.Fatalf("webhook event: %s", h.bodies[0])
	}
	// The webhook can check the event is the harness's and is fresh.
	ts, _ := strconv.ParseInt(h.headers[0].Get(TimestampHeader), 10, 64)
	if h.headers[0].Get(SignatureHeader) != Sign(secret, ts, h.bodies[0]) || time.Since(time.Unix(ts, 0)) > time.Minute {
		t.Fatalf("signature headers: %v", h.headers[0])
	}
	if Sign(secret, ts+1, h.bodies[0]) == Sign(secret, ts, h.bodies[0]) || Sign("another-secret-value-01", ts, h.bodies[0]) == Sign(secret, ts, h.bodies[0]) {
		t.Fatal("the signature does not depend on the time or the secret")
	}
	// The run record never shows a webhook's path or token, and the event
	// body never goes on a command line.
	if out[0].Sink != "webhook "+strings.TrimPrefix(srv.URL, "http://") {
		t.Fatalf("sink name %q", out[0].Sink)
	}
	calls, _ := os.ReadFile(filepath.Join(state, "calls.log"))
	if strings.Contains(string(calls), "seamline.run.finished") {
		t.Fatal("the event body was passed on the command line")
	}
}

func TestWithoutEvidenceByDefault(t *testing.T) {
	aws, state := fakeAWS(t)
	out := Deliver(context.Background(), []Config{{Kind: "s3", Bucket: "findings", Region: "eu-west-1"}}, testRun(t), Options{AWS: aws})
	if !out[0].OK {
		t.Fatalf("%+v", out[0])
	}
	if _, err := os.Stat(filepath.Join(state, "s3", "findings", "app=orders-api", "env=staging", "date=2026-12-02", "run=r20261202t101500-0123456789ab", "evidence")); err == nil {
		t.Fatal("evidence was stored without being asked for")
	}
}

func TestWebhookRetriesAndGivesUp(t *testing.T) {
	deliver := func(statuses ...int) (Delivery, *hook) {
		h := &hook{statuses: statuses}
		srv := httptest.NewServer(h)
		defer srv.Close()
		out := Deliver(context.Background(), []Config{{Kind: "webhook", URL: srv.URL, SecretEnv: "HOOK_SECRET"}}, testRun(t),
			Options{LookupEnv: env, Backoff: time.Millisecond})
		return out[0], h
	}
	if d, h := deliver(503, 502); !d.OK || len(h.bodies) != 3 {
		t.Errorf("two server errors then success: %+v after %d attempts", d, len(h.bodies))
	}
	if d, h := deliver(500, 500, 500); d.OK || len(h.bodies) != 3 {
		t.Errorf("three server errors: %+v after %d attempts", d, len(h.bodies))
	}
	// A refusal is not retried.
	if d, h := deliver(401); d.OK || len(h.bodies) != 1 {
		t.Errorf("refused: %+v after %d attempts", d, len(h.bodies))
	}
	// Unreachable: the error does not repeat the URL.
	out := Deliver(context.Background(), []Config{{Kind: "webhook", URL: "http://127.0.0.1:1/hook?token=supersecret", SecretEnv: "HOOK_SECRET"}},
		testRun(t), Options{LookupEnv: env, Backoff: time.Millisecond})
	if out[0].OK || strings.Contains(out[0].Error, "supersecret") {
		t.Errorf("unreachable webhook: %+v", out[0])
	}
	// No secret, no send.
	h := &hook{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	out = Deliver(context.Background(), []Config{{Kind: "webhook", URL: srv.URL, SecretEnv: "UNSET"}}, testRun(t), Options{LookupEnv: env})
	if out[0].OK || len(h.bodies) != 0 {
		t.Errorf("unsigned event was sent: %+v", out[0])
	}
}

func TestFailuresAreReportedPerSink(t *testing.T) {
	aws, _ := fakeAWS(t)
	t.Setenv("FAKE_AWS_FAIL", "1")
	h := &hook{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	out := Deliver(context.Background(), []Config{
		{Kind: "s3", Bucket: "findings", Region: "eu-west-1"},
		{Kind: "sqs", QueueURL: "https://sqs.eu-west-1.amazonaws.com/1/q", Region: "eu-west-1", Optional: true},
		{Kind: "webhook", URL: srv.URL, SecretEnv: "HOOK_SECRET"},
	}, testRun(t), Options{AWS: aws, LookupEnv: env})
	if out[0].OK || out[1].OK || !out[2].OK {
		t.Fatalf("%+v", out)
	}
	// One sink failing does not stop the others, and the event says
	// nothing was stored.
	if !strings.Contains(string(h.bodies[0]), `"stored":[]`) && !strings.Contains(string(h.bodies[0]), `"stored":null`) {
		t.Fatalf("event after failed storage: %s", h.bodies[0])
	}
	why, failed := Failed(out)
	if !failed || !strings.Contains(why, "s3://findings") {
		t.Fatalf("Failed: %q %v", why, failed)
	}
	// Only the optional one failing is not a failure of the run.
	if _, failed := Failed(out[1:]); failed {
		t.Fatal("an optional sink's failure failed the run")
	}
}

func TestValidate(t *testing.T) {
	good := []Config{
		{Kind: "s3", Bucket: "b", Region: "eu-west-1"},
		{Kind: "webhook", URL: "https://hooks.example.test/seamline", SecretEnv: "S"},
		{Kind: "webhook", URL: "http://127.0.0.1:9000/hook", SecretEnv: "S"},
		{Kind: "sqs", QueueURL: "https://sqs.eu-west-1.amazonaws.com/1/q", Region: "eu-west-1"},
	}
	for _, c := range good {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := map[string]Config{
		"s3 without bucket":      {Kind: "s3", Region: "eu-west-1"},
		"s3 without region":      {Kind: "s3", Bucket: "b"},
		"webhook over HTTP":      {Kind: "webhook", URL: "http://hooks.example.test/seamline", SecretEnv: "S"},
		"webhook without secret": {Kind: "webhook", URL: "https://hooks.example.test/seamline"},
		"sqs without region":     {Kind: "sqs", QueueURL: "https://sqs.eu-west-1.amazonaws.com/1/q"},
		"unknown kind":           {Kind: "kafka"},
	}
	for name, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
