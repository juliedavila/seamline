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

	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/personaswap"
	"github.com/juliedavila/seamline/internal/proxy"
	"github.com/juliedavila/seamline/internal/spec"
)

// pluginRun is everything a persona-swap run leaves behind.
type pluginRun struct {
	summary  personaswap.Summary
	err      error
	findings []map[string]any
	workDir  string
	proxy    *proxy.Proxy
}

// runPersonaSwap runs the real plugin, through the real proxy, against app.
// The OpenAPI document is handed over as a file, as a harness would mount it
// from the repository.
func runPersonaSwap(t *testing.T, app http.Handler, jobPersonas []string, maxRequests int) pluginRun {
	t.Helper()
	return runPersonaSwapWithDoc(t, app, jobPersonas, maxRequests, demoapi.OpenAPI())
}

func runPersonaSwapWithDoc(t *testing.T, app http.Handler, jobPersonas []string, maxRequests int, openAPI []byte) pluginRun {
	t.Helper()
	return runPersonaSwapWithMethods(t, app, jobPersonas, maxRequests, openAPI, nil, nil)
}

// runPersonaSwapWithMethods also sets the methods the job's scope allows;
// nil leaves the proxy's default of GET, HEAD and OPTIONS.
// identities is the job's persona_identities; nil leaves it out.
func runPersonaSwapWithMethods(t *testing.T, app http.Handler, jobPersonas []string, maxRequests int, openAPI []byte, methods []string, identities map[string]string) pluginRun {
	t.Helper()
	appSrv := httptest.NewServer(app)
	t.Cleanup(appSrv.Close)
	appURL, _ := url.Parse(appSrv.URL)

	sum := sha256.Sum256([]byte(jobToken))
	p, err := proxy.NewWithOptions(proxy.Config{Jobs: []proxy.Policy{{
		JobID: jobID, MaxRequests: 1000000, TokenSHA256: hex.EncodeToString(sum[:]),
		AllowedHosts: []string{appURL.Host}, Personas: personas, AllowLoopback: true, Methods: methods,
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
	if err := os.WriteFile(docFile, openAPI, 0o644); err != nil {
		t.Fatal(err)
	}
	job := map[string]any{
		"spec_version": "1.0", "job_id": "01JDPROOF",
		"release":  map[string]any{"app": "orders-api", "version": "1.0.0", "commit": "abcdef1", "env": "qa"},
		"target":   map[string]any{"base_url": appSrv.URL, "openapi": docFile},
		"personas": jobPersonas, "profile": "release-fast",
		"budget": map[string]any{"max_requests": maxRequests, "max_minutes": 1},
	}
	if identities != nil {
		job["persona_identities"] = identities
	}
	raw, _ := json.Marshal(job)
	jobFile := filepath.Join(work, "job.json")
	if err := os.WriteFile(jobFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	k, err := pluginkit.New(personaswap.Info, pluginkit.Config{JobFile: jobFile, WorkDir: work, ProxyURL: pxURL.String()})
	if err != nil {
		t.Fatal(err)
	}
	run := pluginRun{workDir: work, proxy: p}
	run.summary, run.err = personaswap.Run(context.Background(), k)
	if err := k.Finish(run.summary); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(filepath.Join(work, "out", "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var doc map[string]any
		if err := json.Unmarshal(sc.Bytes(), &doc); err != nil {
			t.Fatalf("findings.jsonl line is not JSON: %v", err)
		}
		run.findings = append(run.findings, doc)
	}
	return run
}

func seamlineOf(f map[string]any) map[string]any {
	return f["unmapped"].(map[string]any)["seamline"].(map[string]any)
}

var allPersonas = []string{"customer_basic", "customer_other", "admin"}

// Claim: the seeded authorization flaws are found and reported as valid
// findings, by a plugin that holds no credentials.
func TestPersonaSwapFindsTheSeededAuthorizationFlaws(t *testing.T) {
	run := runPersonaSwap(t, demoapi.New().Handler(), allPersonas, 500)
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	if run.summary.Partial {
		t.Fatal("plugin ran out of budget")
	}

	want := map[string]string{ // correlation key -> seeded flaw
		"CWE-639|GET /orders/{id}|id": "SEAM-DEMO-1",
		"CWE-285|GET /admin/users|":   "SEAM-DEMO-3",
	}
	got := map[string]bool{}
	for _, f := range run.findings {
		if problems, err := spec.ValidateNamed("finding", f); err != nil || len(problems) > 0 {
			t.Errorf("finding does not match the spec: %v %v", err, problems)
		}
		s := seamlineOf(f)
		key := s["correlation_key"].(string)
		got[key] = true
		if _, expected := want[key]; !expected {
			t.Errorf("unexpected finding %s", key)
		}
		if s["confirmed"] != true || s["auth_proof"].(map[string]any)["authenticated"] != true {
			t.Errorf("%s: should be confirmed and authenticated: %v", key, s)
		}
		for _, ev := range s["evidence"].([]any) {
			if _, err := os.Stat(filepath.Join(run.workDir, "out", "evidence", ev.(string))); err != nil {
				t.Errorf("%s: evidence file missing: %v", key, err)
			}
		}
	}
	for key, flaw := range want {
		if !got[key] {
			t.Errorf("%s (%s) was not found", flaw, key)
		}
	}
	if len(run.findings) != len(want) {
		t.Errorf("got %d findings, want %d", len(run.findings), len(want))
	}

	// Nothing the plugin wrote contains a session or the job token.
	_ = filepath.WalkDir(filepath.Join(run.workDir, "out"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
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

	// Every request went through the proxy, and each persona authenticated.
	st, _ := run.proxy.Stats(jobID)
	if st.Requests != run.summary.Requests {
		t.Errorf("plugin made %d requests but the proxy saw %d", run.summary.Requests, st.Requests)
	}
	for _, p := range allPersonas {
		if st.Personas[p].Authenticated == 0 {
			t.Errorf("persona %s never authenticated", p)
		}
	}
}

// fixed wraps the demo API with the authorization checks it is missing.
func fixed(api http.Handler) http.Handler {
	owner := map[string]string{"1": "demo-alice", "2": "demo-bob"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if id, ok := strings.CutPrefix(r.URL.Path, "/orders/"); ok && token != "demo-admin" && owner[id] != token {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		if r.URL.Path == "/admin/users" && token != "demo-admin" {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
			return
		}
		api.ServeHTTP(w, r)
	})
}

// Claim: once the flaws are fixed the plugin reports nothing. No false
// positives, and the run still counts as authenticated.
func TestPersonaSwapIsQuietOnAFixedApp(t *testing.T) {
	run := runPersonaSwap(t, fixed(demoapi.New().Handler()), allPersonas, 500)
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	if len(run.findings) != 0 {
		t.Fatalf("reported %d findings on a fixed app: %v", len(run.findings), run.findings)
	}
	if len(run.summary.Tested) != 2 {
		t.Fatalf("both checks should still have run: %v (skipped: %v)", run.summary.Tested, run.summary.Skipped)
	}
}

// Claim: a scan that cannot authenticate fails; it is never a clean pass.
func TestPersonaSwapFailsWhenNothingAuthenticates(t *testing.T) {
	lockedOut := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	})
	run := runPersonaSwap(t, lockedOut, allPersonas, 500)
	if run.err == nil {
		t.Fatal("a run in which no persona authenticated must fail")
	}
	if len(run.findings) != 0 {
		t.Fatalf("unexpected findings: %v", run.findings)
	}
}

// Claim: when the budget runs out the plugin stops and says so. A partial
// run is reported as partial.
func TestPersonaSwapReportsAPartialRun(t *testing.T) {
	run := runPersonaSwap(t, demoapi.New().Handler(), allPersonas, 4)
	if run.err != nil {
		t.Fatalf("running out of budget is not a failure: %v", run.err)
	}
	if !run.summary.Partial {
		t.Fatal("the run should be marked partial")
	}
	if run.summary.Requests > 4 {
		t.Fatalf("made %d requests on a budget of 4", run.summary.Requests)
	}
}

// Claim: authorization intent comes from the repository, never from the
// running app. A job that points at a URL is refused before any request.
func TestIntentIsNeverFetchedFromTheRunningApp(t *testing.T) {
	work := t.TempDir()
	job := map[string]any{
		"spec_version": "1.0", "job_id": "01JDPROOF",
		"release":  map[string]any{"app": "orders-api", "version": "1.0.0", "commit": "abcdef1", "env": "qa"},
		"target":   map[string]any{"base_url": "http://app.example.test", "openapi": "http://app.example.test/openapi.json"},
		"personas": allPersonas, "profile": "release-fast",
		"budget": map[string]any{"max_requests": 10, "max_minutes": 1},
	}
	raw, _ := json.Marshal(job)
	jobFile := filepath.Join(work, "job.json")
	if err := os.WriteFile(jobFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := pluginkit.New(personaswap.Info, pluginkit.Config{JobFile: jobFile, WorkDir: work, ProxyURL: "http://j:t@proxy.example.test:8080"})
	if err == nil || !strings.Contains(err.Error(), "openapi") {
		t.Fatalf("a job whose OpenAPI document is a URL must be refused, got: %v", err)
	}
}

// Claim: missing intent is visible. The demo document declares who may call
// every authenticated operation; a document with the declarations removed
// is reported as uncovered, and the check that depends on them does not
// silently pass.
func TestUndeclaredOperationsAreReported(t *testing.T) {
	declared := runPersonaSwap(t, demoapi.New().Handler(), allPersonas, 500)
	s := declared.summary
	if s.IntentDeclared != 5 || s.IntentTotal != 5 || len(s.Undeclared) != 0 {
		t.Fatalf("demo document: declared %d of %d, undeclared %v", s.IntentDeclared, s.IntentTotal, s.Undeclared)
	}
	if len(s.IntentDocumentSHA256) != 64 {
		t.Fatalf("summary should record the intent document's hash, got %q", s.IntentDocumentSHA256)
	}
	sawPost := false
	for _, sk := range s.Skipped {
		if sk.Operation == "POST /orders" {
			sawPost = true
		}
	}
	if !sawPost {
		t.Errorf("operations the plugin does not test should be listed: %v", s.Skipped)
	}

	// Strip every declaration from the document.
	var doc map[string]any
	if err := json.Unmarshal(demoapi.OpenAPI(), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "x-seamline-privileged-personas")
	for _, item := range doc["paths"].(map[string]any) {
		if get, ok := item.(map[string]any)["get"].(map[string]any); ok {
			delete(get, "x-seamline-allowed-personas")
		}
	}
	stripped, _ := json.Marshal(doc)

	bare := runPersonaSwapWithDoc(t, demoapi.New().Handler(), allPersonas, 500, stripped)
	if bare.err != nil {
		t.Fatalf("plugin failed: %v", bare.err)
	}
	b := bare.summary
	want := []string{"GET /admin/users", "GET /orders", "GET /orders/{id}", "GET /whoami"}
	// Only the reads were stripped; the one write keeps its declaration.
	if b.IntentDeclared != 1 || b.IntentTotal != 5 || strings.Join(b.Undeclared, ",") != strings.Join(want, ",") {
		t.Fatalf("stripped document: declared %d of %d, undeclared %v", b.IntentDeclared, b.IntentTotal, b.Undeclared)
	}
	if b.IntentDocumentSHA256 == s.IntentDocumentSHA256 {
		t.Error("a changed intent document must have a different hash")
	}
	// Ownership is still inferred, so the cross-owner flaw is still found;
	// the admin-only flaw cannot be judged without a declaration.
	if len(bare.findings) != 1 || seamlineOf(bare.findings[0])["correlation_key"] != "CWE-639|GET /orders/{id}|id" {
		t.Fatalf("stripped document: findings %v", bare.findings)
	}
}

// Claim: every plugin's manifest is a valid Seamline plugin manifest.
func TestPluginManifestsAreValid(t *testing.T) {
	files, err := filepath.Glob("../../plugins/*/plugin.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no plugin manifests found: %v", err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if problems, err := spec.ValidateNamed("plugin", doc); err != nil || len(problems) > 0 {
			t.Errorf("%s invalid: %v %v", file, err, problems)
		}
	}
}
