package proof

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/schemathesis"
	"github.com/juliedavila/seamline/internal/proxy"
	"github.com/juliedavila/seamline/internal/spec"
)

// runSchemathesis runs the adapter with the real Schemathesis CLI, through
// the real proxy, against app. It skips when the CLI is not installed; CI
// runs the same thing inside the plugin's container image.
//
//nolint:staticcheck // ST1008: the error is one of the things under test, read beside the summary
func runSchemathesis(t *testing.T, app http.Handler) (schemathesis.Summary, error, []map[string]any, string) {
	t.Helper()
	if _, err := exec.LookPath("st"); err != nil {
		t.Skip("the Schemathesis CLI (st) is not installed")
	}
	appSrv := httptest.NewServer(app)
	t.Cleanup(appSrv.Close)
	appURL, _ := url.Parse(appSrv.URL)

	sum := sha256.Sum256([]byte(jobToken))
	p, err := proxy.NewWithOptions(proxy.Config{Jobs: []proxy.Policy{{
		JobID: jobID, MaxRequests: 1000000, TokenSHA256: hex.EncodeToString(sum[:]),
		AllowedHosts: []string{appURL.Host}, Methods: []string{"GET", "HEAD", "OPTIONS", "POST"},
		Personas: personas, AllowLoopback: true,
	}}}, nil, proxy.Options{LookupEnv: func(k string) (string, bool) { v, ok := demoSessions[k]; return v, ok }})
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(p)
	t.Cleanup(px.Close)
	pxURL, _ := url.Parse(px.URL)
	pxURL.User = url.UserPassword(jobID, jobToken)

	work := t.TempDir()
	docFile := filepath.Join(work, "openapi.json")
	if err := os.WriteFile(docFile, demoapi.OpenAPI(), 0o644); err != nil {
		t.Fatal(err)
	}
	job := map[string]any{
		"spec_version": "1.0", "job_id": "01JDPROOF",
		"release":  map[string]any{"app": "orders-api", "version": "1.0.0", "commit": "abcdef1", "env": "qa"},
		"target":   map[string]any{"base_url": appSrv.URL, "openapi": docFile},
		"personas": allPersonas, "profile": "release-fast",
		"budget": map[string]any{"max_requests": 5000, "max_minutes": 3},
	}
	raw, _ := json.Marshal(job)
	jobFile := filepath.Join(work, "job.json")
	if err := os.WriteFile(jobFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	k, err := pluginkit.New(schemathesis.Info, pluginkit.Config{JobFile: jobFile, WorkDir: work, ProxyURL: pxURL.String()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	summary, runErr := schemathesis.Run(ctx, k, schemathesis.Options{MaxExamples: 15})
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
	return summary, runErr, findings, work
}

// Claim: the seeded server error is found by Schemathesis, confirmed by
// replay, and reported as one valid finding.
func TestSchemathesisFindsTheSeededServerError(t *testing.T) {
	summary, err, findings, work := runSchemathesis(t, demoapi.New().Handler())
	if err != nil {
		t.Fatalf("adapter failed: %v", err)
	}
	if summary.Partial || summary.StopReason != "completed" {
		t.Fatalf("run did not complete: %+v", summary)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want exactly 1 (SEAM-DEMO-2): %v", len(findings), findings)
	}
	f := findings[0]
	if problems, err := spec.ValidateNamed("finding", f); err != nil || len(problems) > 0 {
		t.Errorf("finding does not match the spec: %v %v", err, problems)
	}
	s := seamlineOf(f)
	if s["correlation_key"] != "CWE-755|POST /orders|" || s["confirmed"] != true {
		t.Errorf("finding: %v", s)
	}
	if summary.Requests == 0 || summary.Authenticated == 0 {
		t.Errorf("the proxy should have seen authenticated requests: %+v", summary)
	}
	_ = filepath.WalkDir(work, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Base(path) == "job.json" {
			return err
		}
		data, _ := os.ReadFile(path)
		for _, secret := range []string{"demo-alice", "demo-bob", "demo-admin", jobToken} {
			if strings.Contains(string(data), secret) {
				t.Errorf("%s contains %q", path, secret)
			}
		}
		return nil
	})
}

// Claim: once the server error is fixed, Schemathesis reports nothing.
func TestSchemathesisIsQuietOnAFixedApp(t *testing.T) {
	api := demoapi.New().Handler()
	fixedAPI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/orders" {
			body, _ := io.ReadAll(r.Body)
			var in struct {
				Quantity *int `json:"quantity"`
			}
			// A missing quantity is zero too. Schemathesis found that case
			// when this fix only checked for an explicit 0.
			if json.Unmarshal(body, &in) == nil && (in.Quantity == nil || *in.Quantity == 0) {
				http.Error(w, `{"error":"quantity is required and must not be zero"}`, http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		api.ServeHTTP(w, r)
	})
	summary, err, findings, _ := runSchemathesis(t, fixedAPI)
	if err != nil {
		t.Fatalf("adapter failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("reported %d findings on a fixed app: %v", len(findings), findings)
	}
	if summary.Operations != 6 {
		t.Fatalf("all six operations should still be exercised: %+v", summary)
	}
}
