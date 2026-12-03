// Package docsource lets the harness read an app's OpenAPI document for
// itself, at the commit being released.
//
// A pipeline can prove which commit it runs at, but a document it sends is
// only what it says the document is. A pipeline that sent last month's
// document would have the gate compare the wrong thing: an operation
// opened to more callers since then would not show. With a source
// configured, the harness fetches the document from the repository host at
// the proven commit and ignores what the pipeline sent.
package docsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// MaxBytes is the largest document the harness will read.
const MaxBytes = 4 << 20

// Config says where an app's OpenAPI document is. It is part of an app's
// pipeline binding in the registry.
type Config struct {
	// URL is the document's address, with {commit} where the commit goes,
	// for example
	// https://api.github.com/repos/example/orders-api/contents/openapi.json?ref={commit}
	URL string `json:"url"`
	// TokenEnv names the environment variable holding the harness's own
	// read-only credential for the repository host. Empty sends none.
	TokenEnv string `json:"token_env,omitempty"`
	// Header and Prefix say how the credential is sent. Defaults:
	// Authorization and "Bearer ".
	Header string `json:"header,omitempty"`
	Prefix string `json:"prefix,omitempty"`
	// Accept is sent as the Accept header. GitHub's contents API returns
	// the file itself for "application/vnd.github.raw".
	Accept string `json:"accept,omitempty"`
}

// A full commit ID: SHA-1 or SHA-256. A branch or tag name can be moved,
// so it would not tie the document to the release.
var fullCommit = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// Validate checks the configuration.
func (c Config) Validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return errors.New("openapi_source needs a url")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname())) {
		return errors.New("openapi_source url must be https (plain http is accepted only for a loopback address)")
	}
	if strings.Count(c.URL, "{commit}") != 1 {
		return errors.New("openapi_source url needs {commit} exactly once, where the commit goes")
	}
	return nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Fetch reads the document at the given commit.
func (c Config) Fetch(ctx context.Context, client *http.Client, commit string) ([]byte, error) {
	if !fullCommit.MatchString(commit) {
		return nil, errors.New("the commit is not a full commit ID, so a document cannot be tied to it")
	}
	base := http.DefaultClient
	if client != nil {
		base = client
	}
	// A redirect could carry the credential, or the request, somewhere the
	// registry never named.
	noRedirect := *base
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.Replace(c.URL, "{commit}", commit, 1), nil)
	if err != nil {
		return nil, err
	}
	if c.Accept != "" {
		req.Header.Set("Accept", c.Accept)
	}
	if c.TokenEnv != "" {
		token := strings.TrimSpace(os.Getenv(c.TokenEnv))
		if token == "" {
			return nil, fmt.Errorf("openapi source: %s is not set", c.TokenEnv)
		}
		header, prefix := c.Header, c.Prefix
		if header == "" {
			header, prefix = "Authorization", "Bearer "
		}
		req.Header.Set(header, prefix+token)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		return nil, errors.New("the repository host could not be reached") // the error text could include the URL's query
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the repository host answered status %d", resp.StatusCode)
	}
	doc, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil {
		return nil, errors.New("the document was cut short")
	}
	if len(doc) > MaxBytes {
		return nil, errors.New("the document is larger than 4 MB")
	}
	if len(doc) == 0 {
		return nil, errors.New("the document is empty")
	}
	return doc, nil
}
