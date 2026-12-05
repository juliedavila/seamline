package proof

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/nuclei"
	"github.com/juliedavila/seamline/internal/proxy"
	"github.com/juliedavila/seamline/internal/spec"
	"github.com/juliedavila/seamline/internal/testneed"
)

// fakeNuclei stands in for the Nuclei CLI. It takes the same flags the
// adapter passes, makes one real request through the proxy, and writes a
// result line in Nuclei's JSONL shape when the exposed endpoint answers.
// The real tool is exercised in CI, inside the plugin's container image.
const fakeNuclei = `#!/bin/sh
out=""; base=""; persona=""; proxy=""
while [ $# -gt 0 ]; do
  case "$1" in
    -version) echo "Nuclei Engine Version: v9.9.9"; exit 0;;
    -jsonl-export) out="$2"; shift;;
    -u) base="$2"; shift;;
    -proxy) proxy="$2"; shift;;
    -H) persona="$2"; shift;;
  esac
  shift
done
if [ -n "$persona" ]; then
  body=$(curl -s --max-time 10 -x "$proxy" -H "$persona" "$base/debug/config")
else
  body=$(curl -s --max-time 10 -x "$proxy" "$base/debug/config")
fi
case "$body" in
  *signing_secret*)
    printf '{"template-id":"exposed-debug-config","info":{"name":"Debug configuration endpoint exposed","severity":"high","description":"A debug endpoint returns configuration.","classification":{"cwe-id":["cwe-200"]}},"type":"http","matched-at":"%s/debug/config","request":"GET /debug/config HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n","response":"HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n{}","matcher-status":true}\n' "$base" > "$out"
    ;;
esac
`

//nolint:staticcheck // ST1008: the error is one of the things under test, read beside the summary
func runNuclei(t *testing.T, app http.Handler) (nuclei.Summary, error, []map[string]any) {
	t.Helper()
	testneed.Tools(t, "curl")
	appSrv := httptest.NewServer(app)
	t.Cleanup(appSrv.Close)
	appURL, _ := url.Parse(appSrv.URL)

	sum := sha256.Sum256([]byte(jobToken))
	p, err := proxy.NewWithOptions(proxy.Config{Jobs: []proxy.Policy{{
		JobID: jobID, MaxRequests: 1000000, TokenSHA256: hex.EncodeToString(sum[:]),
		AllowedHosts: []string{appURL.Host}, Personas: personas, AllowLoopback: true,
	}}}, nil, proxy.Options{LookupEnv: func(k string) (string, bool) { v, ok := demoSessions[k]; return v, ok }})
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(p)
	t.Cleanup(px.Close)
	pxURL, _ := url.Parse(px.URL)
	pxURL.User = url.UserPassword(jobID, jobToken)

	work := t.TempDir()
	bin := filepath.Join(work, "nuclei")
	if err := os.WriteFile(bin, []byte(fakeNuclei), 0o755); err != nil {
		t.Fatal(err)
	}
	templates := filepath.Join(work, "templates")
	_ = os.MkdirAll(templates, 0o755)
	_ = os.WriteFile(filepath.Join(templates, "t.yaml"), []byte("id: t\n"), 0o644)

	job := map[string]any{
		"spec_version": "1.0", "job_id": "01JDPROOF",
		"release":  map[string]any{"app": "orders-api", "version": "1.0.0", "commit": "abcdef1", "env": "qa"},
		"target":   map[string]any{"base_url": appSrv.URL},
		"personas": allPersonas, "profile": "release-fast",
		"budget": map[string]any{"max_requests": 500, "max_minutes": 1},
	}
	raw, _ := json.Marshal(job)
	jobFile := filepath.Join(work, "job.json")
	if err := os.WriteFile(jobFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	k, err := pluginkit.New(nuclei.Info, pluginkit.Config{JobFile: jobFile, WorkDir: work, ProxyURL: pxURL.String()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	summary, runErr := nuclei.Run(ctx, k, nuclei.Options{Binary: bin, Templates: templates})
	if err := k.Finish(summary); err != nil {
		t.Fatal(err)
	}

	var findings []map[string]any
	f, err := os.Open(filepath.Join(work, "out", "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var doc map[string]any
		if err := json.Unmarshal(sc.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		findings = append(findings, doc)
	}
	return summary, runErr, findings
}

// Claim: the adapter turns a Nuclei match into one valid, confirmed finding,
// and a match seen in both passes is reported once, as unauthenticated.
func TestNucleiAdapterReportsTheExposedEndpoint(t *testing.T) {
	summary, err, findings := runNuclei(t, demoapi.New().Handler())
	if err != nil {
		t.Fatalf("adapter failed: %v", err)
	}
	if strings.Join(summary.Passes, ",") != "unauthenticated,customer_basic" || summary.Tool != "nuclei 9.9.9" {
		t.Fatalf("summary: %+v", summary)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1 (SEAM-DEMO-4, deduplicated across passes): %v", len(findings), findings)
	}
	f := findings[0]
	if problems, err := spec.ValidateNamed("finding", f); err != nil || len(problems) > 0 {
		t.Errorf("finding does not match the spec: %v %v", err, problems)
	}
	s := seamlineOf(f)
	proof := s["auth_proof"].(map[string]any)
	if s["correlation_key"] != "CWE-200|GET /debug/config|" || s["confirmed"] != true || proof["authenticated"] != false {
		t.Errorf("finding: %v", s)
	}
	if f["severity_id"] != float64(4) {
		t.Errorf("severity: %v", f["severity_id"])
	}
	if summary.Requests < 3 { // two passes and one replay, counted by the proxy
		t.Errorf("the proxy should have counted the tool's requests: %+v", summary)
	}
}

// Claim: with the endpoint gone, the adapter reports nothing and succeeds.
func TestNucleiAdapterIsQuietOnAFixedApp(t *testing.T) {
	api := demoapi.New().Handler()
	summary, err, findings := runNuclei(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/debug") {
			http.NotFound(w, r)
			return
		}
		api.ServeHTTP(w, r)
	}))
	if err != nil {
		t.Fatalf("adapter failed: %v", err)
	}
	if len(findings) != 0 || summary.Findings != 0 {
		t.Fatalf("reported findings on a fixed app: %v", findings)
	}
}

// Claim: a persona that is refused on every request fails the run.
func TestNucleiAdapterFailsWhenThePersonaIsRefused(t *testing.T) {
	_, err, _ := runNuclei(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	}))
	if err == nil || !strings.Contains(err.Error(), "coverage failure") {
		t.Fatalf("expected a coverage failure, got: %v", err)
	}
}
