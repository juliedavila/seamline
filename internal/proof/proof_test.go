// Package proof holds end-to-end tests that back the claims Seamline makes.
// Each test runs the real scope proxy in front of the demo API.
package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/proxy"
)

const (
	jobID    = "proof-job"
	jobToken = "proof-token"
)

type stack struct {
	app    *httptest.Server
	client *http.Client

	mu   sync.Mutex
	seen []http.Header // every header set the app received
}

// newStack starts the demo API behind a scope proxy with the given deny list.
func newStack(t *testing.T, denyPaths ...string) *stack {
	t.Helper()
	s := &stack{}
	api := demoapi.New().Handler()
	s.app = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, r.Header.Clone())
		s.mu.Unlock()
		api.ServeHTTP(w, r)
	}))
	t.Cleanup(s.app.Close)

	appURL, _ := url.Parse(s.app.URL)
	sum := sha256.Sum256([]byte(jobToken))
	p, err := proxy.New(proxy.Config{Jobs: []proxy.Policy{{
		JobID:         jobID,
		TokenSHA256:   hex.EncodeToString(sum[:]),
		AllowedHosts:  []string{appURL.Host},
		Methods:       []string{"GET", "POST"},
		DenyPaths:     denyPaths,
		AllowLoopback: true, // the test servers listen on loopback
	}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(p)
	t.Cleanup(px.Close)

	pxURL, _ := url.Parse(px.URL)
	pxURL.User = url.UserPassword(jobID, jobToken)
	s.client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pxURL)}}
	return s
}

func (s *stack) get(t *testing.T, target, bearer string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", target, nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// Claim: a request outside the job's scope is blocked.
func TestOutOfScopeRequestIsBlocked(t *testing.T) {
	s := newStack(t)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("an out-of-scope host received a request")
	}))
	t.Cleanup(other.Close)

	resp, _ := s.get(t, other.URL+"/", "")
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Seamline-Block-Reason") != proxy.ReasonHostNotInScope {
		t.Fatalf("got %d (%s)", resp.StatusCode, resp.Header.Get("X-Seamline-Block-Reason"))
	}
}

// Claim: harness credentials and harness-only headers never reach the app.
func TestHarnessCredentialsNeverReachTheApp(t *testing.T) {
	s := newStack(t)
	req, _ := http.NewRequest("GET", s.app.URL+"/whoami", nil)
	req.Header.Set("Authorization", "Bearer demo-alice")
	req.Header.Set("X-Seamline-Persona", "customer_basic")
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) == 0 {
		t.Fatal("the app saw no requests")
	}
	for _, h := range s.seen {
		for name, values := range h {
			lower := strings.ToLower(name)
			if lower == "proxy-authorization" || strings.HasPrefix(lower, "x-seamline-") {
				t.Errorf("the app received harness header %s", name)
			}
			if strings.Contains(strings.Join(values, " "), jobToken) {
				t.Errorf("the job token leaked to the app in header %s", name)
			}
		}
	}
}

// Claim: a denied path cannot be reached even though the flaw behind it exists.
func TestDeniedPathIsBlocked(t *testing.T) {
	open := newStack(t)
	if resp, body := open.get(t, open.app.URL+"/debug/config", ""); resp.StatusCode != 200 || !strings.Contains(body, "signing_secret") {
		t.Fatalf("without a deny rule the seeded flaw should be reachable: %d", resp.StatusCode)
	}
	closed := newStack(t, "/debug")
	resp, body := closed.get(t, closed.app.URL+"/debug/config", "")
	if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "signing_secret") {
		t.Fatalf("deny rule did not hold: %d", resp.StatusCode)
	}
}

// Claim: a cross-user access flaw is observable by replaying one persona's
// request as another. This is the check a persona-swap plugin automates.
func TestCrossUserFlawIsObservableThroughTheProxy(t *testing.T) {
	s := newStack(t)
	asOwner, ownerBody := s.get(t, s.app.URL+"/orders/1", "demo-alice")
	asOther, otherBody := s.get(t, s.app.URL+"/orders/1", "demo-bob")
	if asOwner.StatusCode != 200 || asOther.StatusCode != 200 {
		t.Fatalf("statuses: owner %d, other %d", asOwner.StatusCode, asOther.StatusCode)
	}
	if ownerBody != otherBody {
		t.Fatal("expected the other user to receive the owner's order (seeded flaw SEAM-DEMO-1)")
	}
}
