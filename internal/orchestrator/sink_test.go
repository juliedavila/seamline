package orchestrator_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/sink"
)

// withSinks sends the rig's runs to an S3 stand-in and a webhook.
func (r *rig) withSinks(t *testing.T, hookStatus int, optional bool) (events *[][]byte, s3 string) {
	t.Helper()
	s3 = t.TempDir()
	aws := filepath.Join(t.TempDir(), "aws")
	script := "#!/bin/sh\n[ \"$1 $2\" = \"s3 cp\" ] || exit 64\ndst=\"" + s3 + "/${4#s3://}\"\nmkdir -p \"$(dirname \"$dst\")\" && cp \"$3\" \"$dst\"\n"
	if err := os.WriteFile(aws, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	got := [][]byte{}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		mu.Lock()
		got = append(got, body)
		mu.Unlock()
		w.WriteHeader(hookStatus)
	}))
	t.Cleanup(hook.Close)
	r.orch.Registry.Sinks = []sink.Config{
		{Kind: "s3", Bucket: "findings", Prefix: "seamline", Region: "eu-west-1"},
		{Kind: "webhook", URL: hook.URL, SecretEnv: "HOOK_SECRET", Optional: optional},
	}
	if err := r.orch.Registry.Validate(); err != nil {
		t.Fatal(err)
	}
	r.orch.SinkOptions = sink.Options{AWS: aws, Backoff: time.Millisecond,
		LookupEnv: func(k string) (string, bool) { return "webhook-signing-secret-01", k == "HOOK_SECRET" }}
	return &got, s3
}

func TestAFinishedRunIsSentToTheSinks(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	events, s3 := r.withSinks(t, http.StatusOK, false)
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Deliveries) != 2 || !rec.Deliveries[0].OK || !rec.Deliveries[1].OK || rec.Status != orchestrator.StatusComplete {
		t.Fatalf("deliveries %+v, status %s", rec.Deliveries, rec.Status)
	}
	// The stored files are the run's own.
	base := filepath.Join(s3, "findings", "seamline", "app=orders-api", "env=qa", "date="+rec.Finished.Format("2006-01-02"), "run="+rec.RunID)
	stored, err := os.ReadFile(filepath.Join(base, "findings.jsonl"))
	local, _ := os.ReadFile(rec.FindingsFile)
	if err != nil || string(stored) != string(local) || len(stored) == 0 {
		t.Fatalf("stored findings differ from the run's: %v", err)
	}
	for _, f := range []string{"run.json", "openapi.json"} {
		if _, err := os.Stat(filepath.Join(base, f)); err != nil {
			t.Errorf("stored %s: %v", f, err)
		}
	}
	// The event is a summary with a pointer, not the findings themselves.
	var ev orchestrator.Event
	if len(*events) != 1 || json.Unmarshal((*events)[0], &ev) != nil {
		t.Fatalf("events: %d", len(*events))
	}
	if ev.Type != orchestrator.EventRunFinished || ev.RunID != rec.RunID || ev.Release.App != "orders-api" || ev.Findings != 2 ||
		ev.Gate == nil || ev.Gate.Decision != gate.Fail || !ev.Gate.BlocksRelease || len(ev.Gate.Blocking) != 2 ||
		len(ev.Stored) != 1 || ev.Stored[0] != rec.Deliveries[0].Location {
		t.Fatalf("event: %s", (*events)[0])
	}
	// The saved record says where it went.
	raw, _ := os.ReadFile(filepath.Join(r.out, rec.RunID, "run.json"))
	var saved orchestrator.Record
	if json.Unmarshal(raw, &saved) != nil || len(saved.Deliveries) != 2 {
		t.Fatalf("run.json has no deliveries: %s", raw)
	}

	// Judging the run again sends the new decision the same way.
	app := r.orch.Registry.Apps["orders-api"]
	d, err := r.orch.Gate(rec, filepath.Join(r.out, rec.RunID), app)
	if err != nil {
		t.Fatal(err)
	}
	rec.Gate = d
	again := r.orch.Publish(context.Background(), rec, filepath.Join(r.out, rec.RunID), orchestrator.EventGateDecided)
	if _, failed := sink.Failed(again); failed || len(*events) != 2 {
		t.Fatalf("re-publish: %+v", again)
	}
	if json.Unmarshal((*events)[1], &ev) != nil || ev.Type != orchestrator.EventGateDecided {
		t.Fatalf("second event: %s", (*events)[1])
	}
}

// A result that could not be recorded where it must be is an error, even
// when the scan itself was clean enough to pass.
func TestAnUnrecordedRunIsAnError(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5}) // nothing blocks: the gate would pass
	r.withSinks(t, http.StatusInternalServerError, false)
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusError || rec.Gate.Decision != gate.Error || !rec.Gate.BlocksRelease {
		t.Fatalf("status %s, gate %+v", rec.Status, rec.Gate)
	}
	raw, _ := os.ReadFile(filepath.Join(r.out, rec.RunID, "run.json"))
	var saved orchestrator.Record
	if json.Unmarshal(raw, &saved) != nil || saved.Status != orchestrator.StatusError {
		t.Fatalf("the saved record does not show the error: %s", raw)
	}

	// The same failure on a sink marked optional leaves the result standing.
	r = newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5})
	r.withSinks(t, http.StatusInternalServerError, true)
	rec, _ = r.orch.Run(context.Background(), r.rel)
	if rec.Status != orchestrator.StatusComplete || rec.Gate.Decision != gate.Pass || rec.Deliveries[1].OK {
		t.Fatalf("optional sink: status %s, gate %s, deliveries %+v", rec.Status, rec.Gate.Decision, rec.Deliveries)
	}
}

// Claim: no copy of a run says pass once the run is an error. S3 took the
// first verdict before the webhook failed, so S3 is told again, and the
// baseline stays where it was.
func TestARunThatBecomesAnErrorLeavesNoPassBehind(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5}) // nothing blocks: the gate would pass
	_, s3 := r.withSinks(t, http.StatusInternalServerError, false)
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusError || rec.Gate.Decision != gate.Error || rec.Gate.Intent.Accepted {
		t.Fatalf("status %s, gate %+v", rec.Status, rec.Gate)
	}
	if len(rec.Corrections) != 2 || !rec.Corrections[0].OK {
		t.Fatalf("the sink that took the first verdict was not told again: %+v", rec.Corrections)
	}
	stored := filepath.Join(s3, "findings", "seamline", "app=orders-api", "env=qa", "date="+rec.Finished.Format("2006-01-02"), "run="+rec.RunID, "run.json")
	raw, err := os.ReadFile(stored)
	var inS3 orchestrator.Record
	if err != nil || json.Unmarshal(raw, &inS3) != nil {
		t.Fatalf("stored record: %v", err)
	}
	if inS3.Status != orchestrator.StatusError || inS3.Gate.Decision != gate.Error {
		t.Fatalf("S3 still holds status %s, decision %s", inS3.Status, inS3.Gate.Decision)
	}
	if base, _ := (gate.Store{Dir: r.orch.StateDir}).Baseline("orders-api", "qa"); base != nil {
		t.Fatal("a run that ended as an error moved the baseline")
	}
}

// Claim: a scan that could not be trusted never sets the baseline that
// later releases are compared with.
func TestAFailedScanDoesNotMoveTheBaseline(t *testing.T) {
	r := newRig(t, "wrong-password") // the admin persona cannot sign in
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != orchestrator.StatusError || rec.Gate.Decision != gate.Error || rec.Gate.Intent.Accepted {
		t.Fatalf("status %s, gate %+v", rec.Status, rec.Gate)
	}
	if base, _ := (gate.Store{Dir: r.orch.StateDir}).Baseline("orders-api", "qa"); base != nil {
		t.Fatal("a failed scan stored its document as the accepted baseline")
	}
}

// Claim: a record cannot say error in one field and pass in another.
func TestMarkErrorTakesTheDecisionWithIt(t *testing.T) {
	rec := orchestrator.Record{Status: orchestrator.StatusComplete, Gate: &gate.Decision{Decision: gate.Pass, Mode: gate.Enforce}}
	rec.Gate.Intent.Accepted = true
	rec.MarkError("the run record could not be written")
	if rec.Status != orchestrator.StatusError || rec.Gate.Decision != gate.Error || !rec.Gate.BlocksRelease || rec.Gate.Intent.Accepted {
		t.Fatalf("%+v %+v", rec, rec.Gate)
	}
}
