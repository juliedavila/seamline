package server_test

import (
	"net/http"
	"testing"

	"github.com/juliedavila/seamline/internal/server"
)

// Claim: when the release record has no version, the run is named after the
// release ID. The version the pipeline sent is not believed, as with
// everything else it says.
func TestAVersionThePipelineSendsIsNeverBelieved(t *testing.T) {
	r := newReleaseRig(t)
	token := r.appToken()
	status, out := r.submit(token, server.Request{App: "ledger-api", Env: "staging", ReleaseID: "REL-1043", Version: "999"})
	if status != http.StatusAccepted {
		t.Fatalf("submit: %d %v", status, out)
	}
	rel := r.finished(token, out["run_id"].(string))["release"].(map[string]any)
	if rel["version"] != "REL-1043" {
		t.Fatalf("version %v: want the release ID, not what the pipeline sent", rel["version"])
	}
}
