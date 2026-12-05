package pluginkit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// seen is one request as the stand-in proxy received it.
type seen struct {
	Method  string
	URL     string // absolute for a proxied request
	Proxied bool   // false when the request was addressed to the proxy itself
	Header  http.Header
	Body    string
}

// fakeProxy stands in for the scope proxy. Requests sent through it go to
// target; requests addressed to it go to direct, or get a 404.
type fakeProxy struct {
	srv    *httptest.Server
	target http.HandlerFunc
	direct http.HandlerFunc

	mu   sync.Mutex
	reqs []seen
}

func startProxy(t *testing.T, target, direct http.HandlerFunc) *fakeProxy {
	t.Helper()
	p := &fakeProxy{target: target, direct: direct}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		proxied := r.URL.Host != ""
		p.mu.Lock()
		p.reqs = append(p.reqs, seen{Method: r.Method, URL: r.URL.String(), Proxied: proxied, Header: r.Header.Clone(), Body: string(body)})
		p.mu.Unlock()
		switch {
		case proxied && p.target != nil:
			p.target(w, r)
		case !proxied && p.direct != nil:
			p.direct(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// URL is the proxy's address with the job's credentials, as a plugin gets it.
func (p *fakeProxy) URL() string {
	u, _ := url.Parse(p.srv.URL)
	u.User = url.UserPassword("job-1", "token")
	return u.String()
}

// proxied returns the requests that were sent through the proxy to a target.
func (p *fakeProxy) proxied() []seen {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []seen
	for _, r := range p.reqs {
		if r.Proxied {
			out = append(out, r)
		}
	}
	return out
}

// directTo returns the requests addressed to the proxy itself at path.
func (p *fakeProxy) directTo(path string) []seen {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []seen
	for _, r := range p.reqs {
		if !r.Proxied && r.URL == path {
			out = append(out, r)
		}
	}
	return out
}

// writeJob writes a valid job file with the given request budget.
func writeJob(t *testing.T, maxRequests int) string {
	t.Helper()
	raw := fmt.Sprintf(`{"spec_version":"1.0","job_id":"job-1","release":{"app":"orders-api","version":"1","commit":"0000000","env":"qa"},`+
		`"target":{"base_url":"http://app.example.test/"},"personas":[],"profile":"release-fast","budget":{"max_requests":%d,"max_minutes":1}}`, maxRequests)
	file := filepath.Join(t.TempDir(), "job.json")
	if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// newKit makes a Kit whose way out is the given proxy URL.
func newKit(t *testing.T, proxyURL string, maxRequests int) *Kit {
	t.Helper()
	k, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, maxRequests), WorkDir: t.TempDir(), ProxyURL: proxyURL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.out.Close() })
	return k
}

// offlineKit makes a Kit for tests that never send a request.
func offlineKit(t *testing.T) *Kit {
	t.Helper()
	return newKit(t, startProxy(t, nil, nil).URL(), 10)
}

// shortCtx bounds every request a test makes, so a broken check fails
// instead of hanging.
func shortCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// findingLines reads findings.jsonl back as one document per line.
func findingLines(t *testing.T, k *Kit) []map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(k.outDir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	for sc.Scan() {
		var doc map[string]any
		if err := json.Unmarshal(sc.Bytes(), &doc); err != nil {
			t.Fatalf("findings.jsonl holds a line that is not JSON: %v\n%s", err, sc.Text())
		}
		out = append(out, doc)
	}
	return out
}

// seamlineOf digs the harness's own block out of a finding line.
func seamlineOf(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	unmapped, _ := doc["unmapped"].(map[string]any)
	s, ok := unmapped["seamline"].(map[string]any)
	if !ok {
		t.Fatalf("finding has no unmapped.seamline block: %v", doc)
	}
	return s
}

// aFinding is a finding that matches the spec.
func aFinding() Finding {
	return Finding{Check: "exposed-config", Title: "t", Description: "d", Severity: 4, Weakness: "w", CWE: "CWE-200",
		Method: "GET", Path: "/debug/config", Parameter: "id", Persona: "buyer", Authenticated: true, Confirmed: true}
}
