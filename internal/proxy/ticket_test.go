package proxy

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/ticket"
)

type ticketRig struct {
	t     *testing.T
	priv  ed25519.PrivateKey
	proxy *Proxy
	px    string
	up    *httptest.Server
	rec   *recorder
	host  string
}

// newTicketRig starts an upstream and a proxy that accepts tickets for
// orders-api/staging on that upstream only, with no fixed jobs at all.
func newTicketRig(t *testing.T, mutate func(*Config)) *ticketRig {
	t.Helper()
	pub, priv, _ := ticket.GenerateKey()
	rec := &recorder{}
	up := httptest.NewServer(rec)
	t.Cleanup(up.Close)
	host := hostOf(t, up.URL)
	cfg := Config{Tickets: &TicketConfig{
		MaxRequests: 50, MaxTTLSeconds: 600,
		Scopes: []TicketScope{{App: "orders-api", Env: "staging", Hosts: []string{host},
			Methods: []string{"GET", "POST"}, DenyPaths: []string{"/internal"}, AllowLoopback: true}},
	}}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := NewWithOptions(cfg, nil, Options{TicketKeys: []ed25519.PublicKey{pub},
		LookupEnv: env(map[string]string{"BROKER_TOKEN": "proxy-to-broker"})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return &ticketRig{t: t, priv: priv, proxy: p, px: srv.URL, up: up, rec: rec, host: host}
}

func (r *ticketRig) claims() ticket.Claims {
	now := time.Now()
	return ticket.Claims{JobID: "run1-swap", App: "orders-api", Env: "staging", Hosts: []string{r.host},
		Methods: []string{"GET"}, MaxRequests: 5, IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix()}
}

func (r *ticketRig) sign(c ticket.Claims) string {
	r.t.Helper()
	tok, err := ticket.Sign(r.priv, c)
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func (r *ticketRig) get(jobID, token, path string, headers map[string]string) *http.Response {
	r.t.Helper()
	resp, _ := do(r.t, clientFor(r.t, r.px, jobID, token), "GET", r.up.URL+path, headers)
	return resp
}

func TestTicketAdmitsAJobWithoutAnyConfiguredJobs(t *testing.T) {
	r := newTicketRig(t, nil)
	tok := r.sign(r.claims())
	if resp := r.get("run1-swap", tok, "/a", nil); resp.StatusCode != http.StatusUnauthorized { // upstream answers 401 without a session
		t.Fatalf("status %d", resp.StatusCode)
	}
	// The ticket's own rules and the proxy's scope both apply.
	wantBlocked(t, r.get("run1-swap", tok, "/internal/metrics", nil), 403, ReasonPathDenied)
	resp, _ := do(t, clientFor(t, r.px, "run1-swap", tok), "POST", r.up.URL+"/a", nil)
	wantBlocked(t, resp, 403, ReasonMethodNotAllowed) // scope allows POST, this ticket does not
	resp, _ = do(t, clientFor(t, r.px, "run1-swap", tok), "GET", "http://other.example.test/", nil)
	wantBlocked(t, resp, 403, ReasonHostNotInScope)

	// The budget is counted across requests on the same ticket.
	for i := 0; i < 4; i++ {
		r.get("run1-swap", tok, "/a", nil)
	}
	wantBlocked(t, r.get("run1-swap", tok, "/a", nil), 429, ReasonBudgetExhausted)
	if s, ok := r.proxy.Stats("run1-swap"); !ok || s.Requests < 5 {
		t.Fatalf("stats %+v %v", s, ok)
	}
}

func TestTicketsThatAreRefused(t *testing.T) {
	r := newTicketRig(t, nil)
	_, otherKey, _ := ticket.GenerateKey()
	forged, _ := ticket.Sign(otherKey, r.claims())

	mutated := func(f func(*ticket.Claims)) string { c := r.claims(); f(&c); return r.sign(c) }
	cases := map[string]string{
		"signed by another key":     forged,
		"host outside the scope":    mutated(func(c *ticket.Claims) { c.Hosts = []string{"prod.example.com:443"} }),
		"extra host beside a valid": mutated(func(c *ticket.Claims) { c.Hosts = append(c.Hosts, "prod.example.com:443") }),
		"app with no scope":         mutated(func(c *ticket.Claims) { c.App = "payments-api" }),
		"environment with no scope": mutated(func(c *ticket.Claims) { c.Env = "production" }),
		"method outside the scope":  mutated(func(c *ticket.Claims) { c.Methods = []string{"DELETE"} }),
		"budget over the limit":     mutated(func(c *ticket.Claims) { c.MaxRequests = 51 }),
		"lifetime over the limit":   mutated(func(c *ticket.Claims) { c.Expires = c.IssuedAt + 3600 }),
		"personas with no broker":   mutated(func(c *ticket.Claims) { c.Personas = []string{"admin"} }),
		"already expired": mutated(func(c *ticket.Claims) {
			c.IssuedAt -= 600
			c.Expires = c.IssuedAt + 300
		}),
	}
	for name, tok := range cases {
		if resp := r.get("run1-swap", tok, "/a", nil); resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: status %d, want 407", name, resp.StatusCode)
		}
	}
	// A valid ticket presented under another job's name.
	if resp := r.get("some-other-job", r.sign(r.claims()), "/a", nil); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("ticket used under another job ID: status %d", resp.StatusCode)
	}
	if r.rec.last() != "<no request>" {
		t.Fatal("a refused ticket still reached the target")
	}
}

func TestTicketStopsWorkingWhenItExpires(t *testing.T) {
	r := newTicketRig(t, nil)
	c := r.claims()
	c.IssuedAt = time.Now().Add(-time.Minute).Unix()
	c.Expires = time.Now().Add(2 * time.Second).Unix()
	tok := r.sign(c)
	if resp := r.get("run1-swap", tok, "/a", nil); resp.StatusCode == http.StatusProxyAuthRequired {
		t.Fatal("fresh ticket refused")
	}
	time.Sleep(2100 * time.Millisecond)
	if resp := r.get("run1-swap", tok, "/a", nil); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expired ticket still works: status %d", resp.StatusCode)
	}
}

func TestTicketPersonasComeFromTheBroker(t *testing.T) {
	idp := testRealm(t, "nonprod")
	fb := newFakeBroker(t, idp)
	r := newTicketRig(t, func(c *Config) {
		c.Broker = &BrokerConfig{URL: fb.URL, TokenEnv: "BROKER_TOKEN"}
		c.AllowedIssuers = []string{idp.Issuer()}
	})
	c := r.claims()
	c.Personas = []string{"admin"}
	tok := r.sign(c)
	if resp := r.get("run1-swap", tok, "/a", map[string]string{PersonaHeader: "admin"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.HasPrefix(r.rec.last(), "Bearer ey") {
		t.Fatalf("upstream saw %q", r.rec.last())
	}
	if fb.requests[0]["app"] != "orders-api" || fb.requests[0]["env"] != "staging" || fb.requests[0]["job_id"] != "run1-swap" {
		t.Fatalf("broker request %v", fb.requests[0])
	}
	// A persona the ticket does not list is unknown to the job.
	wantBlocked(t, r.get("run1-swap", tok, "/a", map[string]string{PersonaHeader: "customer_basic"}), 403, ReasonPersonaUnknown)
}

func TestTicketConfigIsValidated(t *testing.T) {
	good := func() Config {
		return Config{Tickets: &TicketConfig{MaxRequests: 10, Scopes: []TicketScope{{App: "a", Env: "staging", Hosts: []string{"a.example.test:443"}}}}}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"no budget ceiling":   func(c *Config) { c.Tickets.MaxRequests = 0 },
		"no scopes":           func(c *Config) { c.Tickets.Scopes = nil },
		"production scope":    func(c *Config) { c.Tickets.Scopes[0].Env = "Production" },
		"scope without hosts": func(c *Config) { c.Tickets.Scopes[0].Hosts = nil },
		"host without port":   func(c *Config) { c.Tickets.Scopes[0].Hosts = []string{"a.example.test"} },
		"duplicate scope":     func(c *Config) { c.Tickets.Scopes = append(c.Tickets.Scopes, c.Tickets.Scopes[0]) },
		"reserved header":     func(c *Config) { c.Tickets.PersonaHeader = "X-Seamline-Persona" },
	} {
		c := good()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Tickets without a verification key cannot start.
	if _, err := NewWithOptions(good(), nil, Options{}); err == nil {
		t.Error("proxy started with tickets enabled and no key")
	}
}

// Claim: a job that has spent its budget stays out of budget, however its
// ticket is respelled.
func TestARespelledTicketGetsNoNewBudget(t *testing.T) {
	r := newTicketRig(t, nil)
	tok := r.sign(r.claims()) // a budget of 5
	for i := 0; i < 5; i++ {
		r.get("run1-swap", tok, "/a", nil)
	}
	wantBlocked(t, r.get("run1-swap", tok, "/a", nil), 429, ReasonBudgetExhausted)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, tok[len(tok)-1])
	for name, alias := range map[string]string{
		"spare bits set": tok[:len(tok)-1] + string(alphabet[last^1]),
		"a line break":   tok[:len(tok)-3] + "\n" + tok[len(tok)-3:],
	} {
		if resp := r.get("run1-swap", alias, "/a", nil); resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: status %d, want the ticket refused", name, resp.StatusCode)
		}
	}
}
