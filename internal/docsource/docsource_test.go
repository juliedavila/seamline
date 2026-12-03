package docsource

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

func TestFetchReadsTheDocumentAtTheCommit(t *testing.T) {
	t.Setenv("REPO_TOKEN", "read-only")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/moved":
			http.Redirect(w, r, "/"+commit+"/openapi.json", http.StatusFound)
		case r.URL.Path == "/big":
			_, _ = w.Write([]byte(strings.Repeat("x", MaxBytes+1)))
		case r.URL.Path == "/"+commit+"/openapi.json" && r.Header.Get("Authorization") == "Bearer read-only" && r.Header.Get("Accept") == "application/vnd.github.raw":
			_, _ = w.Write([]byte(`{"openapi":"3.0.0"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := Config{URL: srv.URL + "/{commit}/openapi.json", TokenEnv: "REPO_TOKEN", Accept: "application/vnd.github.raw"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	doc, err := c.Fetch(context.Background(), nil, commit)
	if err != nil || string(doc) != `{"openapi":"3.0.0"}` {
		t.Fatalf("%q, %v", doc, err)
	}
	// A name that can be moved does not tie a document to a release.
	for _, moving := range []string{"main", "v1.4.0", commit[:12], strings.ToUpper(commit), commit + "/../x"} {
		if _, err := c.Fetch(context.Background(), nil, moving); err == nil {
			t.Errorf("fetched at %q", moving)
		}
	}
	for name, bad := range map[string]Config{
		"a redirect is not followed": {URL: srv.URL + "/moved?c={commit}"},
		"too large":                  {URL: srv.URL + "/big?c={commit}"},
		"not found":                  {URL: srv.URL + "/missing/{commit}"},
		"credential not set":         {URL: srv.URL + "/{commit}/openapi.json", TokenEnv: "UNSET_TOKEN_VARIABLE"},
	} {
		if _, err := bad.Fetch(context.Background(), nil, commit); err == nil {
			t.Errorf("%s: fetched", name)
		}
	}
}

func TestValidate(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://api.example.test/repos/a/b/contents/openapi.json?ref={commit}": true,
		"http://127.0.0.1:9000/{commit}":                                        true,
		"http://repo.example.test/{commit}":                                     false, // the credential would travel in the clear
		"https://api.example.test/openapi.json":                                 false, // not tied to a commit
		"https://api.example.test/{commit}/{commit}":                            false,
		"": false,
	} {
		if err := (Config{URL: url}).Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
}
