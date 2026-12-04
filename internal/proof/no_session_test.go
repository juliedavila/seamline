package proof

import (
	"net/http"
	"testing"

	"github.com/juliedavila/seamline/internal/demoapi"
)

// Claim: persona-swap asks for each read that needs sign-in with nobody
// signed in. An operation that lost its authentication check is found and
// confirmed; a correct app is asked and yields nothing.
func TestAReadThatAnswersWithoutASessionIsFound(t *testing.T) {
	api := fixed(demoapi.New().Handler())
	// The regression: /orders stopped checking who is asking.
	lost := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orders" && r.Header.Get("Authorization") == "" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"1"}]`))
			return
		}
		api.ServeHTTP(w, r)
	})
	run := runPersonaSwap(t, lost, allPersonas, 500)
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	keys := keysOf(t, run.findings)
	if confirmed, found := keys["CWE-306|GET /orders|"]; !found || !confirmed || len(keys) != 1 {
		t.Fatalf("want one confirmed finding for GET /orders, got %v", keys)
	}

	quiet := runPersonaSwap(t, api, allPersonas, 500)
	if len(quiet.findings) != 0 {
		t.Fatalf("a correct app yielded %d finding(s)", len(quiet.findings))
	}
	// The reads were asked, parameterized ones included, and they are
	// reported apart from the authorization checks.
	asked := map[string]bool{}
	for _, op := range quiet.summary.NoSession {
		asked[op] = true
	}
	for _, op := range []string{"GET /orders", "GET /orders/{id}", "GET /admin/users"} {
		if !asked[op] {
			t.Errorf("%s was not requested without a session: %v", op, quiet.summary.NoSession)
		}
	}
	if len(quiet.summary.Tested) != 2 {
		t.Errorf("the authorization checks should be counted alone: %v", quiet.summary.Tested)
	}
}
