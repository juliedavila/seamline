package releasesource

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func source(t *testing.T, records map[string]string) (Config, *[]string) {
	t.Helper()
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		body, ok := records[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("RELEASES_TOKEN", "read-only-token")
	return Config{URL: srv.URL + "/v1/releases/{id}", TokenEnv: "RELEASES_TOKEN",
		Fields:  Fields{Component: "component.name", Commit: "artifact.commit", Version: "artifact.version"},
		Require: map[string][]string{"status": {"open", "approved"}}}, &auth
}

func TestLookupReadsTheRecordWithTheHarnessCredential(t *testing.T) {
	cfg, auth := source(t, map[string]string{
		"/v1/releases/REL-1042": `{"status":"open","component":{"name":"orders-api"},"artifact":{"commit":"abc123","version":"1.4.0"}}`,
	})
	rel, err := cfg.Lookup(context.Background(), nil, "REL-1042")
	if err != nil {
		t.Fatal(err)
	}
	if rel != (Release{Component: "orders-api", Commit: "abc123", Version: "1.4.0"}) {
		t.Fatalf("got %+v", rel)
	}
	if len(*auth) != 1 || (*auth)[0] != "Bearer read-only-token" {
		t.Fatalf("credential sent: %v", *auth)
	}
}

func TestLookupRefusals(t *testing.T) {
	cfg, auth := source(t, map[string]string{
		"/v1/releases/closed":    `{"status":"closed","component":{"name":"orders-api"},"artifact":{"commit":"abc123"}}`,
		"/v1/releases/no-commit": `{"status":"open","component":{"name":"orders-api"},"artifact":{}}`,
		"/v1/releases/no-status": `{"component":{"name":"orders-api"},"artifact":{"commit":"abc123"}}`,
		"/v1/releases/not-json":  `<html>`,
	})
	for _, id := range []string{"closed", "no-commit", "no-status", "missing"} {
		if _, err := cfg.Lookup(context.Background(), nil, id); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: want a refusal, got %v", id, err)
		}
	}
	// A record that cannot be read is not a refusal: the caller must not
	// take it for "this release may not be scanned".
	if _, err := cfg.Lookup(context.Background(), nil, "not-json"); err == nil || errors.Is(err, ErrRefused) {
		t.Errorf("not-json: want a read error, got %v", err)
	}
	// An ID that could change the URL never leaves the harness.
	before := len(*auth)
	for _, id := range []string{"", "../admin", "a/b", "a?x=1", "a b", "-leading"} {
		if _, err := cfg.Lookup(context.Background(), nil, id); !errors.Is(err, ErrRefused) {
			t.Errorf("%q: want a refusal, got %v", id, err)
		}
	}
	if len(*auth) != before {
		t.Error("a malformed ID was sent to the release system")
	}
}

func TestConfigIsValidated(t *testing.T) {
	bad := []Config{
		{URL: "releases.example.test/{id}"},
		{URL: "https://releases.example.test/v1/releases"},
		{URL: "https://releases.example.test/{id}/{id}"},
		{URL: "https://releases.example.test/{id}", Require: map[string][]string{"status": {}}},
	}
	for _, c := range bad {
		if c.Validate() == nil {
			t.Errorf("%+v should be refused", c)
		}
	}
	if err := (Config{URL: "https://releases.example.test/v1/releases/{id}"}).Validate(); err != nil {
		t.Error(err)
	}
}

// Claim: a release source whose token variable is not set is an error, not
// a refusal, and nothing is sent to the release system without the token.
func TestLookupWithoutItsTokenSendsNothing(t *testing.T) {
	cfg, auth := source(t, map[string]string{
		"/v1/releases/REL-1042": `{"status":"open","component":{"name":"orders-api"},"artifact":{"commit":"abc123","version":"1.4.0"}}`,
	})
	for _, value := range []string{"", "  \n"} {
		t.Setenv("RELEASES_TOKEN", value)
		rel, err := cfg.Lookup(context.Background(), nil, "REL-1042")
		if err == nil || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "RELEASES_TOKEN is not set") {
			t.Errorf("token %q: want an error naming the variable, got %+v, %v", value, rel, err)
		}
	}
	if len(*auth) != 0 {
		t.Errorf("a request was sent without the token; credentials sent: %q", *auth)
	}
}
