package server_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/testneed"
)

// runAction runs the GitHub Action's script the way a workflow job would,
// with a stand-in for GitHub's token endpoint that mints tokens carrying
// the given claims.
func runAction(t *testing.T, r *rig, claims map[string]any, env map[string]string) (code int, output, summary string, outputs map[string]string) {
	t.Helper()
	testneed.Tools(t, "bash", "curl", "jq")
	var audiences []string
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer runner-request-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		audiences = append(audiences, req.URL.Query().Get("audience"))
		c := map[string]any{"aud": req.URL.Query().Get("audience")}
		for k, v := range claims {
			c[k] = v
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": r.token(c)})
	}))
	defer tokens.Close()

	dir := t.TempDir()
	vars := map[string]string{
		"PATH": os.Getenv("PATH"), "HOME": dir,
		"ACTIONS_ID_TOKEN_REQUEST_URL": tokens.URL + "/token?api-version=2", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-request-token",
		"GITHUB_SHA": sha, "GITHUB_OUTPUT": filepath.Join(dir, "output"), "GITHUB_STEP_SUMMARY": filepath.Join(dir, "summary.md"),
		"SEAMLINE_URL": r.srv.URL + "/", "SEAMLINE_AUDIENCE": audience, "SEAMLINE_APP": "orders-api", "SEAMLINE_VERSION": "1.4.0",
		"SEAMLINE_ENV": "staging", "SEAMLINE_OPENAPI": "", "SEAMLINE_PROFILE": "", "SEAMLINE_TIMEOUT_MINUTES": "1",
	}
	for k, v := range env {
		vars[k] = v
	}
	// "script-args" is not a variable: it is what follows the script's name.
	args := strings.Fields(vars["script-args"])
	delete(vars, "script-args")
	cmd := exec.Command("bash", append([]string{"../../.github/actions/scan/scan.sh"}, args...)...)
	for k, v := range vars {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("run script: %v", err)
	}
	sum, _ := os.ReadFile(vars["GITHUB_STEP_SUMMARY"])
	outputs = map[string]string{}
	raw, _ := os.ReadFile(vars["GITHUB_OUTPUT"])
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			outputs[k] = v
		}
	}
	for _, a := range audiences {
		if a != audience {
			t.Errorf("the script asked for audience %q", a)
		}
	}
	return code, string(out), string(sum), outputs
}

// approved adds security's approval of one OpenAPI document to a policy,
// as a first document needs.
func approved(t *testing.T, p gate.Policy, file string) gate.Policy {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	p.IntentApprovals = append(p.IntentApprovals, gate.IntentApproval{DocumentSHA256: hex.EncodeToString(sum[:]), ApprovedBy: "security-lead", Reason: "first document"})
	return p
}

func withGate(p gate.Policy) func(*orchestrator.Registry) {
	return func(reg *orchestrator.Registry) {
		app := reg.Apps["orders-api"]
		app.Gate = &p
		reg.Apps["orders-api"] = app
	}
}

func openapiFile(t *testing.T, adminAllowed string) string {
	t.Helper()
	doc := `{"openapi":"3.0.3","paths":{"/admin/users":{"get":{"security":[{"bearer":[]}],"x-seamline-allowed-personas":["` + adminAllowed + `"]}}}}`
	file := filepath.Join(t.TempDir(), "openapi.json")
	if err := os.WriteFile(file, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestActionPassesWhenTheGatePasses(t *testing.T) {
	floor := gate.Policy{Mode: gate.Enforce, Floor: []gate.FloorRule{{PathPrefix: "/admin", Only: []string{"admin"}}}}
	doc := openapiFile(t, "admin")
	// A first document that nobody has approved stops the job for review.
	r := newRig(t, false, withGate(floor))
	if code, out, _, outputs := runAction(t, r, nil, map[string]string{"SEAMLINE_OPENAPI": doc}); code != 4 || outputs["decision"] != "review" {
		t.Fatalf("first document, not approved: exit %d outputs %v\n%s", code, outputs, out)
	}
	r = newRig(t, false, withGate(approved(t, floor, doc)))
	code, out, summary, outputs := runAction(t, r, nil, map[string]string{"SEAMLINE_OPENAPI": doc})
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if outputs["decision"] != "pass" || outputs["status"] != "complete" || !orchestrator.ValidRunID(outputs["run-id"]) {
		t.Fatalf("outputs %v", outputs)
	}
	if !strings.Contains(summary, "**pass** (enforce)") || !strings.Contains(summary, outputs["run-id"]) {
		t.Fatalf("summary:\n%s", summary)
	}
}

func TestActionFailsTheJobWhenTheGateFails(t *testing.T) {
	floor := gate.Policy{Mode: gate.Enforce, Floor: []gate.FloorRule{{PathPrefix: "/admin", Only: []string{"admin"}}}}
	r := newRig(t, false, withGate(floor))
	// The repository's document opens the admin operation to everyone.
	code, out, summary, outputs := runAction(t, r, nil, map[string]string{"SEAMLINE_OPENAPI": openapiFile(t, "*")})
	if code != 3 || outputs["decision"] != "fail" {
		t.Fatalf("exit %d outputs %v\n%s", code, outputs, out)
	}
	if !strings.Contains(summary, "**fail** (enforce)") || !strings.Contains(summary, "floor rule violation") {
		t.Fatalf("summary:\n%s", summary)
	}
	// In warn mode the same result is reported and the job goes on.
	r = newRig(t, false, withGate(gate.Policy{Mode: gate.Warn, Floor: floor.Floor}))
	code, out, _, outputs = runAction(t, r, nil, map[string]string{"SEAMLINE_OPENAPI": openapiFile(t, "*")})
	if code != 0 || outputs["decision"] != "fail" {
		t.Fatalf("warn mode: exit %d outputs %v\n%s", code, outputs, out)
	}
}

func TestActionFailsWhenItCannotGetAnAnswer(t *testing.T) {
	r := newRig(t, false)
	// A pipeline in another repository is refused.
	code, out, _, _ := runAction(t, r, map[string]any{"repository_id": "5555"}, nil)
	if code != 1 || !strings.Contains(out, "refused the scan request (HTTP 403)") {
		t.Fatalf("other repository: exit %d\n%s", code, out)
	}
	// A job without id-token permission has no token to offer.
	code, out, _, _ = runAction(t, r, nil, map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": ""})
	if code != 1 || !strings.Contains(out, "id-token: write") {
		t.Fatalf("no token: exit %d\n%s", code, out)
	}
	// A document the workflow names but did not check out.
	code, out, _, _ = runAction(t, r, nil, map[string]string{"SEAMLINE_OPENAPI": "/no/such/openapi.json"})
	if code != 1 || !strings.Contains(out, "was not found") {
		t.Fatalf("missing document: exit %d\n%s", code, out)
	}
	// The harness is down.
	code, _, _, _ = runAction(t, r, nil, map[string]string{"SEAMLINE_URL": "http://127.0.0.1:1"})
	if code == 0 {
		t.Fatal("an unreachable harness looked like a pass")
	}
	// With no gate, a clean scan is exit 0.
	code, out, summary, outputs := runAction(t, r, nil, nil)
	if code != 0 || outputs["decision"] != "" || !strings.Contains(summary, "| Scan | complete |") {
		t.Fatalf("no gate: exit %d outputs %v\n%s\n%s", code, outputs, out, summary)
	}
}

// Claim: when a workflow is cancelled, the Action's stop step ends the scan
// it started, and with no run to stop it does nothing.
func TestActionStopsItsScanWhenTheWorkflowIsCancelled(t *testing.T) {
	r := newRig(t, true)
	defer close(r.hold)
	claims := map[string]any{"repository_id": "4242", "ref": "refs/heads/main", "sha": sha}
	_, out := r.submit(r.token(nil), good)
	runID := out["run_id"].(string)

	code, output, _, _ := runAction(t, r, claims, map[string]string{"script-args": "stop", "SEAMLINE_RUN_ID": runID})
	if code != 0 || !strings.Contains(output, "Asked the harness to stop run "+runID) {
		t.Fatalf("stop step: exit %d, output %q", code, output)
	}
	if rec := r.wait(runID); rec["status"] != "error" || !strings.Contains(fmt.Sprint(rec["problem"]), "stopped on request") {
		t.Errorf("after the stop step: status %v, problem %v", rec["status"], rec["problem"])
	}
	code, output, _, _ = runAction(t, r, claims, map[string]string{"script-args": "stop", "SEAMLINE_RUN_ID": runID})
	if code != 0 || !strings.Contains(output, "had already finished") {
		t.Errorf("stopping a finished run: exit %d, output %q", code, output)
	}
	if code, output, _, _ := runAction(t, r, claims, map[string]string{"script-args": "stop"}); code != 0 || strings.TrimSpace(output) != "" {
		t.Errorf("stop with no run: exit %d, output %q", code, output)
	}
}
