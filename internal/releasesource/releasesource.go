// Package releasesource lets the harness look a release up for itself.
//
// Some pipelines cannot prove which commit they are running at: their CI
// system issues no per-job identity, so every job on a build server looks
// the same. For those, the harness takes only a release ID from the
// pipeline and reads the facts (which component, which commit, whether the
// release is in a state worth scanning) from the organization's release
// record system, over an API the pipeline does not control.
package releasesource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Config says how to read one release record. It is part of the registry.
type Config struct {
	// URL is the record's address, with {id} where the release ID goes,
	// for example https://releases.example.test/v1/releases/{id}.
	URL string `json:"url"`
	// TokenEnv names the environment variable holding the harness's own
	// read-only credential for the release system. Empty sends none.
	TokenEnv string `json:"token_env,omitempty"`
	// Header and Prefix say how the credential is sent. Defaults:
	// Authorization and "Bearer ".
	Header string `json:"header,omitempty"`
	Prefix string `json:"prefix,omitempty"`
	// Fields says where in the record's JSON each fact is, as dot-separated
	// paths such as "artifact.commit". Defaults: component, commit, version.
	Fields Fields `json:"fields,omitempty"`
	// Require lists, per path, the values a record must have to be scanned,
	// for example {"status": ["open", "approved"]}.
	Require map[string][]string `json:"require,omitempty"`
}

// Fields locates the facts the harness takes from a record.
type Fields struct {
	Component string `json:"component,omitempty"`
	Commit    string `json:"commit,omitempty"`
	Version   string `json:"version,omitempty"`
}

// Release is what the harness takes from a record.
type Release struct {
	Component string
	Commit    string
	Version   string
}

// ErrRefused marks a record that was read and does not allow a scan: it is
// missing, names no commit, or is not in a required state. Other errors
// mean the release system could not be read.
var ErrRefused = errors.New("release record refused")

var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ValidID reports whether a release ID is safe to put in a URL and a log.
func ValidID(id string) bool { return validID.MatchString(id) }

// Validate checks the configuration.
func (c Config) Validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("release_source needs an http(s) url")
	}
	if strings.Count(c.URL, "{id}") != 1 {
		return errors.New("release_source url needs {id} exactly once, where the release ID goes")
	}
	for path, values := range c.Require {
		if path == "" || len(values) == 0 {
			return fmt.Errorf("release_source require %q lists no accepted values", path)
		}
	}
	return nil
}

// Lookup reads one release record.
func (c Config) Lookup(ctx context.Context, client *http.Client, id string) (Release, error) {
	if !ValidID(id) {
		return Release{}, fmt.Errorf("%w: the release ID is not well formed", ErrRefused)
	}
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.Replace(c.URL, "{id}", url.PathEscape(id), 1), nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("Accept", "application/json")
	if err := c.setToken(req); err != nil {
		return Release{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("release source: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return Release{}, fmt.Errorf("%w: there is no such release", ErrRefused)
	case resp.StatusCode != http.StatusOK:
		return Release{}, fmt.Errorf("release source answered HTTP %d", resp.StatusCode)
	}
	var doc any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return Release{}, fmt.Errorf("release source: the record is not JSON: %w", err)
	}
	for path, accepted := range c.Require {
		got, ok := at(doc, path)
		if !ok || !contains(accepted, got) {
			return Release{}, fmt.Errorf("%w: %s is %q, which does not allow a scan", ErrRefused, path, got)
		}
	}
	f := c.Fields
	rel := Release{}
	rel.Component, _ = at(doc, orDefault(f.Component, "component"))
	rel.Commit, _ = at(doc, orDefault(f.Commit, "commit"))
	rel.Version, _ = at(doc, orDefault(f.Version, "version"))
	if rel.Component == "" || rel.Commit == "" {
		return Release{}, fmt.Errorf("%w: the record names no component or no commit", ErrRefused)
	}
	return rel, nil
}

// setToken puts the release system's token on the request, when the
// configuration names one.
func (c Config) setToken(req *http.Request) error {
	if c.TokenEnv != "" {
		token := strings.TrimSpace(os.Getenv(c.TokenEnv))
		if token == "" {
			return fmt.Errorf("release source: %s is not set", c.TokenEnv)
		}
		header, prefix := c.Header, c.Prefix
		if header == "" {
			header, prefix = "Authorization", "Bearer "
		}
		req.Header.Set(header, prefix+token)
	}
	return nil
}

// at reads a string, number or boolean at a dot-separated path.
func at(doc any, path string) (string, bool) {
	for _, key := range strings.Split(path, ".") {
		m, ok := doc.(map[string]any)
		if !ok {
			return "", false
		}
		if doc, ok = m[key]; !ok {
			return "", false
		}
	}
	switch v := doc.(type) {
	case string:
		return v, true
	case float64:
		return fmt.Sprintf("%.0f", v), true
	case bool:
		return fmt.Sprintf("%t", v), true
	}
	return "", false
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
