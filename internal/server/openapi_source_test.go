package server_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/juliedavila/seamline/internal/docsource"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// docHost stands in for the repository host: one document per commit.
func docHost(t *testing.T, docs map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		doc, ok := docs[r.URL.Query().Get("ref")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(doc))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func withSource(url string) func(*orchestrator.Registry) {
	return func(reg *orchestrator.Registry) {
		app := reg.Apps["orders-api"]
		app.Pipeline.OpenAPISource = &docsource.Config{URL: url + "/openapi.json?ref={commit}"}
		reg.Apps["orders-api"] = app
	}
}

// Claim: with a document source in the binding, the scan uses the document
// at the proven commit. A pipeline that sends an older one changes nothing.
func TestTheHarnessReadsTheDocumentAtTheCommit(t *testing.T) {
	const atCommit = `{"openapi":"3.0.0","info":{"title":"at the commit","version":"1"},"paths":{}}`
	const stale = `{"openapi":"3.0.0","info":{"title":"last month's","version":"1"},"paths":{}}`
	host := docHost(t, map[string]string{sha: atCommit})
	r := newRig(t, false, withSource(host.URL))

	req := good
	req.OpenAPI = stale
	status, out := r.submit(r.token(nil), req)
	if status != http.StatusAccepted {
		t.Fatalf("submit: %d %v", status, out)
	}
	id := out["run_id"].(string)
	rec := r.wait(id)
	used, err := os.ReadFile(filepath.Join(r.runs, id, orchestrator.OpenAPICopy))
	if err != nil {
		t.Fatal(err)
	}
	if string(used) != atCommit {
		t.Fatalf("the scan used %s", used)
	}
	if from := docFrom(rec); from != "harness" {
		t.Errorf("the record says the document came from %q", from)
	}
}

// Claim: when the document cannot be read at the commit, no run starts.
// Falling back to the pipeline's copy would undo the point.
func TestNoDocumentAtTheCommitMeansNoRun(t *testing.T) {
	host := docHost(t, map[string]string{}) // nothing at this commit
	r := newRig(t, false, withSource(host.URL))
	req := good
	req.OpenAPI = `{"openapi":"3.0.0","paths":{}}`
	status, out := r.submit(r.token(nil), req)
	if status != http.StatusBadGateway {
		t.Fatalf("submit: %d %v", status, out)
	}
	if entries, _ := os.ReadDir(r.runs); len(entries) != 0 {
		t.Fatalf("a run was started: %d entries", len(entries))
	}
}

// Without a source, the record says the pipeline supplied the document.
func TestTheRecordSaysWhenThePipelineSentTheDocument(t *testing.T) {
	r := newRig(t, false)
	req := good
	req.OpenAPI = `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{}}`
	_, out := r.submit(r.token(nil), req)
	if from := docFrom(r.wait(out["run_id"].(string))); from != "pipeline" {
		t.Errorf("the record says %q", from)
	}
}

// docFrom reads release.openapi_from out of a run record.
func docFrom(rec map[string]any) string {
	rel, _ := rec["release"].(map[string]any)
	from, _ := rel["openapi_from"].(string)
	return from
}
