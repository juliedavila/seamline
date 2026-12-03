package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: a run the harness was restarted under is answered as an error,
// not as "no such run" and not as still running.
func TestARunCutOffByARestartIsAnError(t *testing.T) {
	r := newRig(t, false)
	id, _ := orchestrator.NewRunID()
	dir := filepath.Join(r.runs, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	left := orchestrator.Record{SpecVersion: orchestrator.SpecVersion, RunID: id, Status: orchestrator.StatusRunning,
		Release: orchestrator.Release{App: "orders-api", Env: "staging", Version: "1.4.0", Commit: sha}}
	raw, _ := json.Marshal(left)
	if err := os.WriteFile(filepath.Join(dir, "run.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	status, out := r.do(http.MethodGet, "/v1/runs/"+id, r.token(nil), nil)
	rec, _ := out["record"].(map[string]any)
	if status != http.StatusOK || out["state"] != "finished" || rec["status"] != orchestrator.StatusError || rec["problem"] != orchestrator.Interrupted {
		t.Fatalf("status %d %v", status, out)
	}
}

// Claim: a panic in one run ends that run as an error and frees its slot.
// The service keeps answering.
func TestAPanicInOneRunDoesNotStopTheService(t *testing.T) {
	r := newRig(t, false)
	panicNext.Store(true)
	status, out := r.submit(r.token(nil), good)
	if status != http.StatusAccepted {
		t.Fatalf("status %d %v", status, out)
	}
	rec := r.wait(out["run_id"].(string))
	if rec["status"] != orchestrator.StatusError {
		t.Fatalf("record %v", rec)
	}
	// The slot is free and the next run of the same app goes through.
	status, out = r.submit(r.token(nil), good)
	if status != http.StatusAccepted {
		t.Fatalf("after the panic: status %d %v", status, out)
	}
	if rec := r.wait(out["run_id"].(string)); rec["status"] != orchestrator.StatusComplete {
		t.Fatalf("after the panic: record %v", rec)
	}
}

// Claim: a shutdown signal stops the runs in flight, each ends as an error
// on disk, and the service can tell when they are all done.
func TestShutdownStopsRunsAndRecordsThem(t *testing.T) {
	r := newRig(t, true) // the plugin waits until told, or until cancelled
	status, out := r.submit(r.token(nil), good)
	if status != http.StatusAccepted {
		t.Fatalf("status %d %v", status, out)
	}
	id := out["run_id"].(string)
	// While it runs, the run is already on disk, marked as running.
	onDisk := func() orchestrator.Record {
		var rec orchestrator.Record
		raw, _ := os.ReadFile(filepath.Join(r.runs, id, "run.json"))
		_ = json.Unmarshal(raw, &rec)
		return rec
	}
	for i := 0; i < 100 && onDisk().Status != orchestrator.StatusRunning; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if got := onDisk().Status; got != orchestrator.StatusRunning {
		t.Fatalf("on disk during the run: %q", got)
	}
	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	if r.svc.Wait(short) {
		t.Fatal("Wait returned while a run was in flight")
	}
	cancel()

	r.stop() // the signal
	done, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !r.svc.Wait(done) {
		t.Fatal("the run did not stop")
	}
	if got := onDisk().Status; got != orchestrator.StatusError {
		t.Fatalf("on disk after shutdown: %q", got)
	}
}
