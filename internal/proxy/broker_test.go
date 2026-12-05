package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/oidc/oidctest"
)

// fakeBroker stands in for the identity broker: it hands out tokens minted
// by a test realm and records what the proxy asked for.
type fakeBroker struct {
	*httptest.Server
	mu       sync.Mutex
	requests []map[string]string
	auth     []string
	status   int // when non-zero, answer with this status
	idp      *oidctest.Server
	ttl      time.Duration
}

func newFakeBroker(t *testing.T, idp *oidctest.Server) *fakeBroker {
	t.Helper()
	fb := &fakeBroker{idp: idp, ttl: 5 * time.Minute}
	fb.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		fb.mu.Lock()
		fb.requests = append(fb.requests, req)
		fb.auth = append(fb.auth, r.Header.Get("Authorization"))
		status, ttl := fb.status, fb.ttl
		fb.mu.Unlock()
		if r.URL.Path != "/v1/sessions" || status != 0 {
			if status == 0 {
				status = http.StatusNotFound
			}
			w.WriteHeader(status)
			return
		}
		users := map[string]string{"customer_basic": "alice", "admin": "admin"}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fb.idp.Mint(users[req["persona"]], ttl)})
	}))
	t.Cleanup(fb.Close)
	return fb
}

func (fb *fakeBroker) count() int {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	return len(fb.requests)
}

func testRealm(t *testing.T, name string) *oidctest.Server {
	t.Helper()
	s := oidctest.New(name, "orders-web", "http://orders.example.test/callback", map[string]oidctest.User{
		"alice": {Password: "pw", Roles: []string{"customer"}}, "admin": {Password: "pw", Roles: []string{"admin"}},
	})
	t.Cleanup(s.Close)
	return s
}

func brokerConfig(host, brokerURL string, issuers ...string) Config {
	return Config{
		Broker:         &BrokerConfig{URL: brokerURL, TokenEnv: "BROKER_TOKEN"},
		AllowedIssuers: issuers,
		Jobs: []Policy{{
			JobID: "j1", TokenSHA256: hashToken("t1"), AllowedHosts: []string{host}, AllowLoopback: true,
			App: "orders-api", Env: "staging", MaxRequests: 100,
			Personas: map[string]Persona{
				"customer_basic": {Header: "Authorization", Prefix: "Bearer ", Broker: true},
				"admin":          {Header: "Authorization", Prefix: "Bearer ", Broker: true},
			},
		}},
	}
}

func startBrokered(t *testing.T, cfg Config) (*Proxy, string) {
	t.Helper()
	p, err := NewWithOptions(cfg, nil, Options{LookupEnv: env(map[string]string{"BROKER_TOKEN": "proxy-to-broker"})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv.URL
}

func TestBrokeredSessionIsAttachedAndCached(t *testing.T) {
	idp := testRealm(t, "nonprod")
	fb := newFakeBroker(t, idp)
	rec := &recorder{}
	up := httptest.NewServer(rec)
	t.Cleanup(up.Close)
	_, px := startBrokered(t, brokerConfig(hostOf(t, up.URL), fb.URL, idp.Issuer()))
	c := clientFor(t, px, "j1", "t1")

	for i := 0; i < 3; i++ {
		resp, _ := do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "customer_basic", "Authorization": "Bearer plugin-supplied"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	got := rec.last()
	if !strings.HasPrefix(got, "Bearer ey") || strings.Count(got, ".") != 2 {
		t.Fatalf("upstream saw %q, expected a brokered token", got)
	}
	if fb.count() != 1 {
		t.Fatalf("expected one broker request for three calls, got %d", fb.count())
	}
	if fb.auth[0] != "Bearer proxy-to-broker" {
		t.Fatalf("proxy authenticated to the broker with %q", fb.auth[0])
	}
	want := map[string]string{"job_id": "j1", "app": "orders-api", "env": "staging", "persona": "customer_basic"}
	for k, v := range want {
		if fb.requests[0][k] != v {
			t.Fatalf("broker request %v, want %s=%s", fb.requests[0], k, v)
		}
	}
	// A second persona gets its own session.
	do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
	if rec.last() == got || fb.count() != 2 {
		t.Fatal("personas shared a session")
	}
}

func TestBrokeredSessionIsRenewedBeforeExpiry(t *testing.T) {
	idp := testRealm(t, "nonprod")
	fb := newFakeBroker(t, idp)
	fb.ttl = 10 * time.Second // inside the thirty-second renewal margin
	up := httptest.NewServer(&recorder{})
	t.Cleanup(up.Close)
	_, px := startBrokered(t, brokerConfig(hostOf(t, up.URL), fb.URL, idp.Issuer()))
	c := clientFor(t, px, "j1", "t1")
	for i := 0; i < 2; i++ {
		do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
	}
	if fb.count() != 2 {
		t.Fatalf("expected a renewal on the second request, got %d broker requests", fb.count())
	}
}

func TestSessionFromAnotherIssuerIsNeverAttached(t *testing.T) {
	nonprod, prod := testRealm(t, "nonprod"), testRealm(t, "production")
	// The broker (wrongly) hands out production tokens; the proxy's own
	// allowlist names only the non-production realm.
	fb := newFakeBroker(t, prod)
	rec := &recorder{}
	up := httptest.NewServer(rec)
	t.Cleanup(up.Close)
	p, px := startBrokered(t, brokerConfig(hostOf(t, up.URL), fb.URL, nonprod.Issuer()))
	c := clientFor(t, px, "j1", "t1")

	resp, _ := do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
	wantBlocked(t, resp, http.StatusBadGateway, ReasonSessionIssuer)
	if rec.last() != "<no request>" {
		t.Fatalf("a request reached the target: %q", rec.last())
	}
	if s, _ := p.Stats("j1"); s.Requests != 0 {
		t.Fatalf("budget was spent on a blocked request: %+v", s)
	}
}

func TestNoSessionMeansNoRequest(t *testing.T) {
	idp := testRealm(t, "nonprod")
	rec := &recorder{}
	up := httptest.NewServer(rec)
	t.Cleanup(up.Close)

	// The broker refuses, fails, or returns something that is not a token.
	for _, status := range []int{http.StatusForbidden, http.StatusBadGateway} {
		fb := newFakeBroker(t, idp)
		fb.status = status
		_, px := startBrokered(t, brokerConfig(hostOf(t, up.URL), fb.URL, idp.Issuer()))
		resp, _ := do(t, clientFor(t, px, "j1", "t1"), "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
		wantBlocked(t, resp, http.StatusBadGateway, ReasonSessionUnavailable)
	}
	garbage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"demo-admin"}`))
	}))
	t.Cleanup(garbage.Close)
	_, px := startBrokered(t, brokerConfig(hostOf(t, up.URL), garbage.URL, idp.Issuer()))
	resp, _ := do(t, clientFor(t, px, "j1", "t1"), "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
	wantBlocked(t, resp, http.StatusBadGateway, ReasonSessionUnavailable)

	// The broker is down.
	_, px = startBrokered(t, brokerConfig(hostOf(t, up.URL), "http://127.0.0.1:1", idp.Issuer()))
	c := clientFor(t, px, "j1", "t1")
	resp, _ = do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
	wantBlocked(t, resp, http.StatusBadGateway, ReasonSessionUnavailable)

	if rec.last() != "<no request>" {
		t.Fatalf("a persona request went out without a session: %q", rec.last())
	}
	// Requests with no persona are unaffected.
	resp, _ = do(t, c, "GET", up.URL+"/a", nil)
	if resp.StatusCode != http.StatusUnauthorized || rec.last() != "" {
		t.Fatalf("unauthenticated request: status %d, upstream saw %q", resp.StatusCode, rec.last())
	}
}

func TestAnExpiredBrokeredSessionIsRefused(t *testing.T) {
	idp := testRealm(t, "nonprod")
	fb := newFakeBroker(t, idp)
	fb.ttl = -time.Minute
	up := httptest.NewServer(&recorder{})
	t.Cleanup(up.Close)
	_, px := startBrokered(t, brokerConfig(hostOf(t, up.URL), fb.URL, idp.Issuer()))
	resp, _ := do(t, clientFor(t, px, "j1", "t1"), "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
	wantBlocked(t, resp, http.StatusBadGateway, ReasonSessionUnavailable)
}

func TestBrokerConfigIsValidated(t *testing.T) {
	good := func() Config {
		return brokerConfig("app.example.test:443", "http://broker:8090", "http://idp.example.test/realms/nonprod")
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Config){
		"no broker configured":     func(c *Config) { c.Broker = nil },
		"no issuer allowlist":      func(c *Config) { c.AllowedIssuers = nil },
		"no app":                   func(c *Config) { c.Jobs[0].App = "" },
		"no env":                   func(c *Config) { c.Jobs[0].Env = "" },
		"broker without token_env": func(c *Config) { c.Broker.TokenEnv = "" },
		"both broker and value_env": func(c *Config) {
			c.Jobs[0].Personas["admin"] = Persona{Header: "Authorization", Broker: true, ValueEnv: "X"}
		},
	}
	for name, mutate := range cases {
		c := good()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: configuration was accepted", name)
		}
	}
	// The broker token must be present at startup.
	if _, err := NewWithOptions(good(), nil, Options{LookupEnv: env(nil)}); err == nil {
		t.Error("proxy started without its broker token")
	}
}
