package docsource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// The OpenAPI source against GitHub's own API. Skipped unless
// SEAMLINE_LIVE_GITHUB is set. It reads a file from this project's public
// repository at the commit tagged v0.1.1, so it needs no credential; set
// SEAMLINE_LIVE_GITHUB_TOKEN to also exercise the token header.
func TestOpenAPISourceAgainstGitHub(t *testing.T) {
	if os.Getenv("SEAMLINE_LIVE_GITHUB") == "" {
		t.Skip("set SEAMLINE_LIVE_GITHUB=1 to run against api.github.com")
	}
	const (
		commit = "b870b7f26814fa9ec374b9435fbe874ff40694be"
		want   = "11fe2ce7ac1d054170cadb48b0aa0ed6c803e26317124c9923b606cc3adc906e"
	)
	cfg := Config{
		URL:    "https://api.github.com/repos/juliedavila/seamline/contents/internal/demoapi/openapi.json?ref={commit}",
		Accept: "application/vnd.github.raw",
	}
	if os.Getenv("SEAMLINE_LIVE_GITHUB_TOKEN") != "" {
		cfg.TokenEnv = "SEAMLINE_LIVE_GITHUB_TOKEN"
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	doc, err := cfg.Fetch(context.Background(), nil, commit)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(doc)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("the document at %s has hash %s, want %s", commit, got, want)
	}
	// A commit the repository does not have yields no document.
	if _, err := cfg.Fetch(context.Background(), nil, "0000000000000000000000000000000000000000"); err == nil {
		t.Error("a document came back for a commit that does not exist")
	}
	// A branch name is not a commit, and is never sent.
	if _, err := cfg.Fetch(context.Background(), nil, "main"); err == nil {
		t.Error("a branch name was accepted as a commit")
	}
}
