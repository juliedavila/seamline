package server_test

import (
	"strings"
	"testing"
	"time"
)

// A scan of the same app and environment is in progress. The Action asks
// again and gets its scan once the first one has finished.
func TestActionWaitsOutABusyHarness(t *testing.T) {
	r := newRig(t, true)
	if status, out := r.submit(r.token(nil), good); status != 202 {
		t.Fatalf("first scan: %d %v", status, out)
	}
	go func() {
		time.Sleep(1500 * time.Millisecond)
		close(r.hold)
	}()
	code, out, _, outputs := runAction(t, r, nil, map[string]string{"SEAMLINE_BUSY_MINUTES": "1", "SEAMLINE_BUSY_INTERVAL": "1"})
	if code != 0 || outputs["status"] != "complete" || !strings.Contains(out, "The harness is busy (HTTP 409)") {
		t.Fatalf("exit %d outputs %v\n%s", code, outputs, out)
	}
}

// With no wait allowed, a busy harness fails the step at once and says so.
func TestActionGivesUpOnABusyHarnessWhenToldNotToWait(t *testing.T) {
	r := newRig(t, true)
	if status, out := r.submit(r.token(nil), good); status != 202 {
		t.Fatalf("first scan: %d %v", status, out)
	}
	code, out, _, outputs := runAction(t, r, nil, map[string]string{"SEAMLINE_BUSY_MINUTES": "0"})
	close(r.hold)
	if code != 1 || outputs["run-id"] != "" || !strings.Contains(out, "still busy after 0 minutes (HTTP 409)") {
		t.Fatalf("exit %d outputs %v\n%s", code, outputs, out)
	}
}
