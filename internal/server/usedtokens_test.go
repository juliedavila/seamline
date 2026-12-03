package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/juliedavila/seamline/internal/server"
)

// restarted returns a new service over the same registry, runs and state,
// as the harness is after a restart: nothing in memory carries over.
func restarted(t *testing.T, r *rig) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(&server.Server{Base: context.Background(), Orch: r.svc.Orch})
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, srv *httptest.Server, token string) int {
	t.Helper()
	body, _ := json.Marshal(good)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/runs", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Claim: a workload token that started a run cannot start another after
// the harness restarts.
func TestAUsedTokenIsStillRefusedAfterARestart(t *testing.T) {
	r := newRig(t, false)
	tok := r.token(nil)
	status, out := r.submit(tok, good)
	if status != http.StatusAccepted {
		t.Fatalf("first submit: %d %v", status, out)
	}
	r.wait(out["run_id"].(string))

	if status := post(t, restarted(t, r), tok); status != http.StatusConflict {
		t.Fatalf("the used token after a restart: status %d", status)
	}
	// The list holds no token and no token ID in the clear.
	raw, err := os.ReadFile(filepath.Join(r.svc.Orch.StateDir, "used-tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(tok)) || bytes.Contains(raw, []byte("eyJ")) {
		t.Fatalf("the list holds a token:\n%s", raw)
	}
}

// Claim: when the list of used tokens cannot be read, no run starts. A
// harness that carried on would accept every token it had already seen.
func TestAnUnreadableListOfUsedTokensStopsNewRuns(t *testing.T) {
	r := newRig(t, false)
	if err := os.MkdirAll(r.svc.Orch.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.svc.Orch.StateDir, "used-tokens.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, out := r.submit(r.token(nil), good); status != http.StatusInternalServerError {
		t.Fatalf("status %d %v", status, out)
	}
}
