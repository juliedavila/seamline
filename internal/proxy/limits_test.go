package proxy

import (
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/ticket"
)

// Claim: a ticket may ask for exactly the proxy's request limit, and not one
// request more.
func TestATicketMayAskForExactlyTheRequestLimit(t *testing.T) {
	r := newTicketRig(t, nil) // the limit is 50
	at := r.claims()
	at.MaxRequests = 50
	if resp := r.get("run1-swap", r.sign(at), "/a", nil); resp.StatusCode == http.StatusProxyAuthRequired {
		t.Fatal("a ticket with a budget equal to the limit was refused")
	}
	over := r.claims()
	over.JobID, over.MaxRequests = "run2-swap", 51
	if resp := r.get("run2-swap", r.sign(over), "/a", nil); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("a ticket with a budget over the limit: status %d, want 407", resp.StatusCode)
	}
}

// Claim: a ticket may allow any method its scope lists, and a scope that
// lists none allows GET, HEAD and OPTIONS only.
func TestATicketsMethodsAreHeldToItsScope(t *testing.T) {
	listed := newTicketRig(t, nil) // the scope lists GET and POST
	c := listed.claims()
	c.Methods = []string{"post"}
	resp, _ := do(t, clientFor(t, listed.px, "run1-swap", listed.sign(c)), "POST", listed.up.URL+"/a", nil)
	if resp.StatusCode != http.StatusUnauthorized { // the upstream's own answer to a request with no session
		t.Fatalf("a method the scope lists: status %d (%s), want the request forwarded",
			resp.StatusCode, resp.Header.Get("X-Seamline-Block-Reason"))
	}

	bare := newTicketRig(t, func(cfg *Config) { cfg.Tickets.Scopes[0].Methods = nil })
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		c := bare.claims()
		c.JobID, c.Methods = "run-"+strings.ToLower(m), []string{m}
		resp, _ := do(t, clientFor(t, bare.px, c.JobID, bare.sign(c)), m, bare.up.URL+"/a", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s under a scope that lists no methods: status %d, want the request forwarded", m, resp.StatusCode)
		}
	}
	c = bare.claims()
	c.JobID, c.Methods = "run-post", []string{"POST"}
	resp, _ = do(t, clientFor(t, bare.px, c.JobID, bare.sign(c)), "POST", bare.up.URL+"/a", nil)
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("POST under a scope that lists no methods: status %d, want the ticket refused", resp.StatusCode)
	}
	if got := len(bare.rec.auth); got != 3 {
		t.Fatalf("the target received %d requests, want the three allowed ones", got)
	}
}

// Claim: a ticket may ask for exactly the proxy's service-call limit, and
// the job then gets that many calls and no more.
func TestATicketMayAskForExactlyTheServiceLimit(t *testing.T) {
	r := newServiceRig(t) // the limit is 3
	tok := r.ticket(func(c *ticket.Claims) { c.ServiceRequests = 3 })
	c := clientFor(t, r.px, "run1-agent", tok)
	for i := 0; i < 3; i++ {
		if resp, _ := do(t, c, "POST", r.model.URL+"/v1/messages", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("call %d of 3: status %d", i+1, resp.StatusCode)
		}
	}
	resp, _ := do(t, c, "POST", r.model.URL+"/v1/messages", nil)
	wantBlocked(t, resp, http.StatusTooManyRequests, ReasonBudgetExhausted)
	if got := len(r.stub.seen); got != 3 {
		t.Fatalf("the service received %d calls, want 3", got)
	}
}

// Claim: a fixed job that lists a service must have a service budget of at
// least one call.
func TestAFixedJobThatListsAServiceNeedsAServiceBudget(t *testing.T) {
	config := func(budget int64) Config {
		return Config{
			Services: map[string]Service{"model": {Host: "api.example.test:443", Header: "x-api-key", ValueEnv: "MODEL_KEY", PathPrefixes: []string{"/v1/messages"}}},
			Jobs: []Policy{{JobID: "j", MaxRequests: 10, TokenSHA256: hashToken("t"), AllowedHosts: []string{"app.example.test:443"},
				Services: []string{"model"}, ServiceRequests: budget}},
		}
	}
	if err := config(1).Validate(); err != nil {
		t.Fatalf("a service budget of one call was refused: %v", err)
	}
	for _, budget := range []int64{0, -1} {
		err := config(budget).Validate()
		if err == nil {
			t.Errorf("a service budget of %d was accepted", budget)
		} else if !strings.Contains(err.Error(), "needs service_requests") {
			t.Errorf("service budget %d: error %q does not name service_requests", budget, err)
		}
	}
}

// Claim: the longest ticket lifetime that can be configured is one day.
func TestTheLongestConfigurableTicketLifetimeIsOneDay(t *testing.T) {
	config := func(seconds int) Config {
		return Config{Tickets: &TicketConfig{MaxRequests: 10, MaxTTLSeconds: seconds,
			Scopes: []TicketScope{{App: "a", Env: "staging", Hosts: []string{"a.example.test:443"}}}}}
	}
	if err := config(24 * 3600).Validate(); err != nil {
		t.Fatalf("a lifetime of exactly one day was refused: %v", err)
	}
	for _, seconds := range []int{24*3600 + 1, -1} {
		if err := config(seconds).Validate(); err == nil {
			t.Errorf("max_ttl_seconds %d was accepted", seconds)
		}
	}
}

// Claim: a proxy with nothing to intercept has no certificate authority and
// says so when asked for its certificate.
func TestAProxyThatInterceptsNothingHasNoCA(t *testing.T) {
	up := echoServer(t)
	p, px := startProxyWith(t, Options{}, Policy{JobID: "j1", MaxRequests: 10, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true})
	if pem := p.CACertPEM(); pem != nil {
		t.Fatalf("a proxy with no intercepted host has a CA certificate: %s", pem)
	}
	resp, err := http.Get(px + "/.seamline/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("ca.pem with nothing intercepted: status %d, want 404", resp.StatusCode)
	}

	// Tickets whose scopes do not intercept leave it without one as well.
	pub, _, _ := ticket.GenerateKey()
	tp, err := NewWithOptions(Config{Tickets: &TicketConfig{MaxRequests: 10,
		Scopes: []TicketScope{{App: "a", Env: "staging", Hosts: []string{"a.example.test:443"}}}}},
		nil, Options{TicketKeys: []ed25519.PublicKey{pub}})
	if err != nil {
		t.Fatal(err)
	}
	if tp.CACertPEM() != nil {
		t.Fatal("a ticket scope that does not intercept gave the proxy a CA")
	}
}
