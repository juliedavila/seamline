// Package proof holds end-to-end tests that back the claims Seamline makes.
// Each test runs the real scope proxy in front of the demo API.
package proof

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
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

// The demo API's placeholder tokens stand in for sessions a broker would mint.
var demoSessions = map[string]string{
	"SESSION_CUSTOMER_BASIC": "demo-alice",
	"SESSION_CUSTOMER_OTHER": "demo-bob",
	"SESSION_ADMIN":          "demo-admin",
}

var personas = map[string]proxy.Persona{
	"customer_basic": {Header: "Authorization", Prefix: "Bearer ", ValueEnv: "SESSION_CUSTOMER_BASIC"},
	"customer_other": {Header: "Authorization", Prefix: "Bearer ", ValueEnv: "SESSION_CUSTOMER_OTHER"},
	"admin":          {Header: "Authorization", Prefix: "Bearer ", ValueEnv: "SESSION_ADMIN"},
}

type stack struct {
	app    *httptest.Server
	proxy  *proxy.Proxy
	client *http.Client

	mu   sync.Mutex
	seen []http.Header // every header set the app received
}

type options struct {
	denyPaths []string
	useTLS    bool
}

// newStack starts the demo API behind a scope proxy.
func newStack(t *testing.T, o options) *stack {
	t.Helper()
	s := &stack{}
	api := demoapi.New().Handler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, r.Header.Clone())
		s.mu.Unlock()
		api.ServeHTTP(w, r)
	})

	opts := proxy.Options{LookupEnv: func(k string) (string, bool) { v, ok := demoSessions[k]; return v, ok }}
	if o.useTLS {
		s.app = httptest.NewTLSServer(handler)
		opts.UpstreamRoots = x509.NewCertPool()
		opts.UpstreamRoots.AddCert(s.app.Certificate())
	} else {
		s.app = httptest.NewServer(handler)
	}
	t.Cleanup(s.app.Close)

	appURL, _ := url.Parse(s.app.URL)
	sum := sha256.Sum256([]byte(jobToken))
	p, err := proxy.NewWithOptions(proxy.Config{Jobs: []proxy.Policy{{
		JobID:         jobID,
		TokenSHA256:   hex.EncodeToString(sum[:]),
		AllowedHosts:  []string{appURL.Host},
		Methods:       []string{"GET", "POST"},
		DenyPaths:     o.denyPaths,
		InterceptTLS:  o.useTLS,
		Personas:      personas,
		AllowLoopback: true, // the test servers listen on loopback
	}}}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	s.proxy = p
	px := httptest.NewServer(p)
	t.Cleanup(px.Close)

	pxURL, _ := url.Parse(px.URL)
	pxURL.User = url.UserPassword(jobID, jobToken)
	tr := &http.Transport{Proxy: http.ProxyURL(pxURL)}
	if o.useTLS {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(p.CACertPEM())
		tr.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	s.client = &http.Client{Transport: tr}
	return s
}

// as sends a GET as a persona and returns the status, the body, and every
// byte of the response as the plugin would receive it.
func (s *stack) as(t *testing.T, persona, target string) (int, string, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", target, nil)
	if persona != "" {
		req.Header.Set(proxy.PersonaHeader, persona)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	dump, err := httputil.DumpResponse(resp, true)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body = io.NopCloser(strings.NewReader(""))
	_, body, _ := strings.Cut(string(dump), "\r\n\r\n")
	return resp.StatusCode, body, string(dump)
}

func (s *stack) appSaw(t *testing.T) []http.Header {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) == 0 {
		t.Fatal("the app saw no requests")
	}
	return append([]http.Header(nil), s.seen...)
}

// Claim: a request outside the job's scope is blocked.
func TestOutOfScopeRequestIsBlocked(t *testing.T) {
	s := newStack(t, options{})
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("an out-of-scope host received a request")
	}))
	t.Cleanup(other.Close)

	req, _ := http.NewRequest("GET", other.URL+"/", nil)
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Seamline-Block-Reason") != proxy.ReasonHostNotInScope {
		t.Fatalf("got %d (%s)", resp.StatusCode, resp.Header.Get("X-Seamline-Block-Reason"))
	}
}

// Claim: a plugin never sees a session token. It names a persona; the proxy
// attaches the session; nothing the plugin receives contains it. Checked
// over plain HTTP and over intercepted HTTPS.
func TestPluginNeverSeesASessionToken(t *testing.T) {
	for name, useTLS := range map[string]bool{"http": false, "intercepted https": true} {
		t.Run(name, func(t *testing.T) {
			s := newStack(t, options{useTLS: useTLS})
			var received strings.Builder
			for _, call := range []struct{ persona, path, wantUser string }{
				{"customer_basic", "/whoami", `"name":"alice"`},
				{"customer_other", "/whoami", `"name":"bob"`},
				{"admin", "/whoami", `"name":"admin"`},
				{"customer_basic", "/orders", `"owner":"alice"`},
			} {
				status, body, dump := s.as(t, call.persona, s.app.URL+call.path)
				if status != 200 || !strings.Contains(body, call.wantUser) {
					t.Fatalf("%s as %s: %d %s", call.path, call.persona, status, body)
				}
				received.WriteString(dump)
			}
			for _, token := range demoSessions {
				if strings.Contains(received.String(), token) {
					t.Errorf("a response the plugin received contains the session token %q", token)
				}
			}
			// The app, on the other hand, did receive the sessions.
			sawAlice := false
			for _, h := range s.appSaw(t) {
				if h.Get("Authorization") == "Bearer demo-alice" {
					sawAlice = true
				}
			}
			if !sawAlice {
				t.Error("the app never received the persona's session")
			}
		})
	}
}

// Claim: harness credentials and harness-only headers never reach the app,
// and a credential the plugin supplies itself is not forwarded.
func TestHarnessCredentialsNeverReachTheApp(t *testing.T) {
	s := newStack(t, options{})
	req, _ := http.NewRequest("GET", s.app.URL+"/whoami", nil)
	req.Header.Set(proxy.PersonaHeader, "customer_basic")
	req.Header.Set("Authorization", "Bearer demo-admin") // an attempt to pick its own identity
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"name":"alice"`) {
		t.Fatalf("the plugin's own credential was honoured: %s", body)
	}
	for _, h := range s.appSaw(t) {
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
	open := newStack(t, options{})
	if status, body, _ := open.as(t, "", open.app.URL+"/debug/config"); status != 200 || !strings.Contains(body, "signing_secret") {
		t.Fatalf("without a deny rule the seeded flaw should be reachable: %d", status)
	}
	for name, useTLS := range map[string]bool{"http": false, "intercepted https": true} {
		closed := newStack(t, options{denyPaths: []string{"/debug"}, useTLS: useTLS})
		status, body, _ := closed.as(t, "", closed.app.URL+"/debug/config")
		if status != http.StatusForbidden || strings.Contains(body, "signing_secret") {
			t.Fatalf("%s: deny rule did not hold: %d", name, status)
		}
	}
}

// Claim: a cross-user access flaw is caught by replaying one persona's
// request as another, without the plugin holding either credential.
func TestCrossUserFlawIsCaughtByPersonaSwap(t *testing.T) {
	s := newStack(t, options{})
	ownerStatus, ownerBody, _ := s.as(t, "customer_basic", s.app.URL+"/orders/1")
	otherStatus, otherBody, _ := s.as(t, "customer_other", s.app.URL+"/orders/1")
	if ownerStatus != 200 || otherStatus != 200 {
		t.Fatalf("statuses: owner %d, other %d", ownerStatus, otherStatus)
	}
	if ownerBody != otherBody {
		t.Fatal("expected the other persona to receive the owner's order (seeded flaw SEAM-DEMO-1)")
	}
}

// Claim: a scan that is not authenticated is visible as such. The proxy's
// per-persona counts separate authenticated responses from rejected ones.
func TestAuthenticationCoverageIsMeasured(t *testing.T) {
	s := newStack(t, options{})
	s.as(t, "customer_basic", s.app.URL+"/whoami")
	s.as(t, "customer_basic", s.app.URL+"/orders")
	st, ok := s.proxy.Stats(jobID)
	if !ok {
		t.Fatal("no stats for the job")
	}
	if got := st.Personas["customer_basic"]; got.Authenticated != 2 || got.Rejected != 0 {
		t.Fatalf("customer_basic: %+v", got)
	}
	if got := st.Personas["customer_other"]; got.Authenticated != 0 {
		t.Fatalf("customer_other made no requests but shows %+v", got)
	}
}
