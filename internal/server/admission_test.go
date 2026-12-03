package server_test

import (
	"net/http"
	"testing"
	"time"
)

// Claim: a workload token starts one run. Used again after that run has
// finished, when no other rule would refuse it, it is still refused.
func TestAUsedTokenCannotStartASecondRun(t *testing.T) {
	r := newRig(t, false)
	tok := r.token(nil)
	status, out := r.submit(tok, good)
	if status != http.StatusAccepted {
		t.Fatalf("first submit: %d %v", status, out)
	}
	r.wait(out["run_id"].(string)) // the app's slot is free again
	if status, out := r.submit(tok, good); status != http.StatusConflict {
		t.Fatalf("the same token after its run finished: %d %v", status, out)
	}
	// A fresh token is fine.
	if status, out := r.submit(r.token(nil), good); status != http.StatusAccepted {
		t.Fatalf("a fresh token: %d %v", status, out)
	}
}

// Claim: the harness runs no more scans at once than its limit, across
// all apps.
func TestTheCapOnConcurrentRunsHolds(t *testing.T) {
	r := newRig(t, true) // plugins wait until released
	r.svc.MaxConcurrent = 1
	status, out := r.submit(r.token(nil), good)
	if status != http.StatusAccepted {
		t.Fatalf("first run: %d %v", status, out)
	}
	// Another app, its own pipeline, its own slot: only the cap stands in the way.
	other := good
	other.App = "payments-api"
	if status, out := r.submit(r.token(map[string]any{"repository_id": "9999"}), other); status != http.StatusTooManyRequests {
		t.Fatalf("a second app at the cap: %d %v", status, out)
	}
	close(r.hold)
	r.wait(out["run_id"].(string))
	// The cap frees up with the run.
	if status, out := r.submit(r.token(nil), good); status != http.StatusAccepted {
		t.Fatalf("a run once the first finished: %d %v", status, out)
	}
}

// Claim: a workload token is not accepted before its not-before time.
func TestATokenNotYetValidIsRefused(t *testing.T) {
	r := newRig(t, false)
	early := r.token(map[string]any{"nbf": time.Now().Add(10 * time.Minute).Unix()})
	if status, out := r.submit(early, good); status != http.StatusUnauthorized {
		t.Fatalf("not valid for ten minutes: %d %v", status, out)
	}
	// A small clock difference between the issuer and the harness is allowed.
	skew := r.token(map[string]any{"nbf": time.Now().Add(5 * time.Second).Unix()})
	if status, out := r.submit(skew, good); status != http.StatusAccepted {
		t.Fatalf("five seconds of clock skew: %d %v", status, out)
	}
}
