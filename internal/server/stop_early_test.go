package server_test

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// onAccepted is a log handler that calls do, once, with the run ID of the
// first run the server logs as accepted. The server writes that line after
// the run has its place and before it has a context of its own, so do runs
// in that gap, on the request's own goroutine.
type onAccepted struct {
	done atomic.Bool
	do   func(runID string)
}

func (h *onAccepted) Enabled(context.Context, slog.Level) bool { return true }
func (h *onAccepted) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *onAccepted) WithGroup(string) slog.Handler            { return h }

func (h *onAccepted) Handle(_ context.Context, rec slog.Record) error {
	event, runID := "", ""
	rec.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "event":
			event = a.Value.String()
		case "run":
			runID = a.Value.String()
		}
		return true
	})
	if rec.Message == "run" && event == "accepted" && h.done.CompareAndSwap(false, true) {
		h.do(runID)
	}
	return nil
}

// Claim: a stop asked for before the run's own context exists is not lost.
// It is carried out when the run starts: the run ends as an error that
// names the request, without the plugin being let go.
func TestAStopAskedForBeforeTheRunStartsIsCarriedOut(t *testing.T) {
	r := newRig(t, true)
	stopper := r.token(map[string]any{"sub": "repo:example/orders-api:ref:refs/heads/main"})
	var stopStatus atomic.Int64
	r.svc.Log = slog.New(&onAccepted{do: func(runID string) {
		req, _ := http.NewRequest(http.MethodDelete, r.srv.URL+"/v1/runs/"+runID, nil)
		req.Header.Set("Authorization", "Bearer "+stopper)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			stopStatus.Store(-1)
			return
		}
		resp.Body.Close()
		stopStatus.Store(int64(resp.StatusCode))
	}})

	status, out := r.submit(r.token(nil), good)
	if status != http.StatusAccepted {
		t.Fatalf("submit: %d %v", status, out)
	}
	if got := stopStatus.Load(); got != http.StatusAccepted {
		t.Fatalf("the early stop was answered with status %d, want 202", got)
	}
	runID := out["run_id"].(string)
	// The plugin is held, so only the stop can end this run.
	finished := false
	for i := 0; i < 60 && !finished; i++ {
		_, out := r.do(http.MethodGet, "/v1/runs/"+runID, r.token(nil), nil)
		if finished = out["state"] == "finished"; !finished {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !finished {
		close(r.hold)
		t.Fatal("a stop asked for before the run started was lost: the run is still going")
	}
	rec := r.wait(runID)
	problem, _ := rec["problem"].(string)
	if rec["status"] != "error" || !strings.Contains(problem, "stopped on request by repo:example/orders-api") {
		t.Errorf("stopped run: status %v, problem %q", rec["status"], problem)
	}
}
