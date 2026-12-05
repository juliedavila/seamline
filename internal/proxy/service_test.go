package proxy

import (
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/ticket"
)

// modelStub records what reaches a "model API".
type modelStub struct {
	mu   sync.Mutex
	seen []http.Header
	path []string
}

func (m *modelStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.seen = append(m.seen, r.Header.Clone())
	m.path = append(m.path, r.Method+" "+r.URL.Path)
	m.mu.Unlock()
	_, _ = io.Copy(io.Discard, r.Body)
	w.Header().Set("Set-Cookie", "tracking=1")
	// A service that echoes the caller's key, as some do when debugging.
	w.Header().Set("X-Debug-Key", r.Header.Get("x-api-key"))
	w.Header().Set("X-Request-Kind", "messages")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

type serviceRig struct {
	t     *testing.T
	priv  ed25519.PrivateKey
	proxy *Proxy
	px    string
	model *httptest.Server
	stub  *modelStub
	app   *httptest.Server
}

func newServiceRig(t *testing.T) *serviceRig {
	t.Helper()
	pub, priv, _ := ticket.GenerateKey()
	stub := &modelStub{}
	model := httptest.NewServer(stub)
	t.Cleanup(model.Close)
	app := httptest.NewServer(&recorder{})
	t.Cleanup(app.Close)
	cfg := Config{
		Services: map[string]Service{"model": {Host: hostOf(t, model.URL), Header: "x-api-key", ValueEnv: "MODEL_KEY",
			PathPrefixes: []string{"/v1/messages"}, AllowLoopback: true, PlainHTTP: true}},
		Tickets: &TicketConfig{MaxRequests: 50, MaxServiceRequests: 3, Scopes: []TicketScope{
			{App: "orders-api", Env: "staging", Hosts: []string{hostOf(t, app.URL)}, AllowLoopback: true, Services: []string{"model"}},
			{App: "payments-api", Env: "staging", Hosts: []string{hostOf(t, app.URL)}, AllowLoopback: true},
		}},
	}
	p, err := NewWithOptions(cfg, nil, Options{TicketKeys: []ed25519.PublicKey{pub}, LookupEnv: env(map[string]string{"MODEL_KEY": "sk-model-secret"})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return &serviceRig{t: t, priv: priv, proxy: p, px: srv.URL, model: model, stub: stub, app: app}
}

func (r *serviceRig) ticket(mutate func(*ticket.Claims)) string {
	now := time.Now()
	c := ticket.Claims{JobID: "run1-agent", App: "orders-api", Env: "staging", Hosts: []string{hostOf(r.t, r.app.URL)},
		MaxRequests: 10, Services: []string{"model"}, ServiceRequests: 2, IssuedAt: now.Unix(), Expires: now.Add(5 * time.Minute).Unix()}
	if mutate != nil {
		mutate(&c)
	}
	tok, err := ticket.Sign(r.priv, c)
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

func TestServiceCallGetsTheCredentialFromTheProxy(t *testing.T) {
	r := newServiceRig(t)
	c := clientFor(t, r.px, "run1-agent", r.ticket(nil))
	resp, body := do(t, c, "POST", r.model.URL+"/v1/messages", map[string]string{
		"x-api-key": "plugin-supplied", "Authorization": "Bearer plugin-supplied", "Cookie": "a=b", "anthropic-version": "2023-06-01"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	got := r.stub.seen[0]
	if got.Get("x-api-key") != "sk-model-secret" || got.Get("Authorization") != "" || got.Get("Cookie") != "" {
		t.Fatalf("model saw credentials %v", got)
	}
	if got.Get("anthropic-version") != "2023-06-01" || got.Get("Proxy-Authorization") != "" {
		t.Fatalf("model saw headers %v", got)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("a cookie from the service reached the plugin")
	}
	if resp.Header.Get("X-Debug-Key") != "" || resp.Header.Get("X-Request-Kind") != "messages" {
		t.Fatalf("the service's key came back to the plugin in a header, or a harmless header was dropped: %v", resp.Header)
	}
	if s, _ := r.proxy.Stats("run1-agent"); s.ServiceRequests != 1 || s.Requests != 0 {
		t.Fatalf("service calls must be counted apart from target requests: %+v", s)
	}
}

func TestServiceIsNarrow(t *testing.T) {
	r := newServiceRig(t)
	c := clientFor(t, r.px, "run1-agent", r.ticket(nil))
	for name, req := range map[string]struct{ method, path, reason string }{
		"another path":          {"POST", "/v1/files", ReasonServicePath},
		"the root":              {"POST", "/", ReasonServicePath},
		"prefix look-alike":     {"POST", "/v1/messages-export", ReasonServicePath},
		"path that climbs back": {"POST", "/v1/messages/../files", ReasonServicePath},
		"another method":        {"GET", "/v1/messages", ReasonMethodNotAllowed},
		"delete":                {"DELETE", "/v1/messages/123", ReasonMethodNotAllowed},
	} {
		resp, _ := do(t, c, req.method, r.model.URL+req.path, nil)
		wantBlocked(t, resp, 403, req.reason)
		_ = name
	}
	if len(r.stub.seen) != 0 {
		t.Fatalf("blocked calls reached the service: %v", r.stub.path)
	}
	// The service budget is its own.
	for i := 0; i < 2; i++ {
		if resp, _ := do(t, c, "POST", r.model.URL+"/v1/messages", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("call %d: status %d", i, resp.StatusCode)
		}
	}
	resp, _ := do(t, c, "POST", r.model.URL+"/v1/messages", nil)
	wantBlocked(t, resp, 429, ReasonBudgetExhausted)
	// The target is still reachable and unaffected.
	if resp, _ := do(t, c, "GET", r.app.URL+"/a", nil); resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		t.Fatalf("target request after the service budget ran out: %d", resp.StatusCode)
	}
}

func TestServiceNeedsTheTicketAndTheScope(t *testing.T) {
	r := newServiceRig(t)
	// A ticket that does not list the service cannot reach its host.
	plain := r.ticket(func(c *ticket.Claims) { c.Services, c.ServiceRequests = nil, 0 })
	resp, _ := do(t, clientFor(t, r.px, "run1-agent", plain), "POST", r.model.URL+"/v1/messages", nil)
	wantBlocked(t, resp, 403, ReasonHostNotInScope)

	for name, tok := range map[string]string{
		"app whose scope allows no service": r.ticket(func(c *ticket.Claims) { c.App = "payments-api" }),
		"unknown service":                   r.ticket(func(c *ticket.Claims) { c.Services = []string{"storage"} }),
		"service budget over the limit":     r.ticket(func(c *ticket.Claims) { c.ServiceRequests = 4 }),
		"no service budget":                 r.ticket(func(c *ticket.Claims) { c.ServiceRequests = 0 }),
	} {
		resp, _ := do(t, clientFor(t, r.px, "run1-agent", tok), "POST", r.model.URL+"/v1/messages", nil)
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: status %d, want 407", name, resp.StatusCode)
		}
	}
	if len(r.stub.seen) != 0 {
		t.Fatal("a refused job reached the service")
	}
}

func TestServiceConfigIsValidated(t *testing.T) {
	good := func() Config {
		return Config{
			Services: map[string]Service{"model": {Host: "api.example.test:443", Header: "x-api-key", ValueEnv: "K", PathPrefixes: []string{"/v1/messages"}}},
			Tickets: &TicketConfig{MaxRequests: 10, MaxServiceRequests: 5,
				Scopes: []TicketScope{{App: "a", Env: "staging", Hosts: []string{"a.example.test:443"}, Services: []string{"model"}}}},
		}
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	set := func(f func(*Service)) func(*Config) {
		return func(c *Config) { s := c.Services["model"]; f(&s); c.Services["model"] = s }
	}
	for name, mutate := range map[string]func(*Config){
		"whole host":             set(func(s *Service) { s.PathPrefixes = nil }),
		"root prefix":            set(func(s *Service) { s.PathPrefixes = []string{"/"} }),
		"host without port":      set(func(s *Service) { s.Host = "api.example.test" }),
		"no credential variable": set(func(s *Service) { s.ValueEnv = "" }),
		"reserved header":        set(func(s *Service) { s.Header = "X-Seamline-Persona" }),
		"scope names unknown":    func(c *Config) { c.Tickets.Scopes[0].Services = []string{"storage"} },
		"no service ceiling":     func(c *Config) { c.Tickets.MaxServiceRequests = 0 },
	} {
		c := good()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A missing credential stops startup.
	pub, _, _ := ticket.GenerateKey()
	if _, err := NewWithOptions(good(), nil, Options{TicketKeys: []ed25519.PublicKey{pub}, LookupEnv: env(nil)}); err == nil {
		t.Error("proxy started without the service credential")
	}
}

// bodyStub records the bodies a service receives, and whether each one's
// length matched what its headers said.
type bodyStub struct {
	mu     sync.Mutex
	bodies []string
	sizeOK []bool
}

func (b *bodyStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	b.mu.Lock()
	b.bodies = append(b.bodies, string(body))
	b.sizeOK = append(b.sizeOK, r.ContentLength == int64(len(body)))
	b.mu.Unlock()
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func redactionRig(t *testing.T, noRedaction bool) (*bodyStub, *Proxy, *http.Client, string) {
	t.Helper()
	stub := &bodyStub{}
	model := httptest.NewServer(stub)
	t.Cleanup(model.Close)
	cfg := Config{
		Services: map[string]Service{"model": {Host: hostOf(t, model.URL), Header: "x-api-key", ValueEnv: "MODEL_KEY",
			PathPrefixes: []string{"/v1/messages"}, AllowLoopback: true, PlainHTTP: true, NoRedaction: noRedaction}},
		Jobs: []Policy{{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"), AllowedHosts: []string{"app.example.test:443"},
			Services: []string{"model"}, ServiceRequests: 20}},
	}
	p, err := NewWithOptions(cfg, nil, Options{LookupEnv: env(map[string]string{"MODEL_KEY": "sk-model-secret"})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return stub, p, clientFor(t, srv.URL, "j1", "t1"), model.URL
}

func post(t *testing.T, c *http.Client, url, body string) *http.Response {
	t.Helper()
	resp, err := c.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// A plugin that does no redaction at all still cannot send a secret to the
// model: the proxy removes it on the way out.
func TestTheProxyRedactsWhatLeavesForAService(t *testing.T) {
	stub, p, c, model := redactionRig(t, false)
	// An app response, inside a tool result, inside a model request.
	leaky := `{"model":"m","max_tokens":100,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1",` +
		`"content":"{\"status\":200,\"untrusted_response_body\":\"{\\\"signing_secret\\\":\\\"s3cr3t-value-123\\\",\\\"owner\\\":\\\"alice@example.test\\\",\\\"item\\\":\\\"keyboard\\\"}\"}"}]}]}`
	if resp := post(t, c, model+"/v1/messages", leaky); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	got := stub.bodies[0]
	for _, secret := range []string{"s3cr3t-value-123", "alice@example.test"} {
		if strings.Contains(got, secret) {
			t.Errorf("the service received %q: %s", secret, got)
		}
	}
	// What is not sensitive, and the request's own shape, arrive intact.
	for _, kept := range []string{"keyboard", `"max_tokens":100`, `"tool_use_id":"toolu_1"`, `"model":"m"`} {
		if !strings.Contains(got, kept) {
			t.Errorf("the service did not receive %q: %s", kept, got)
		}
	}
	if !stub.sizeOK[0] {
		t.Error("the body's length did not match its headers after redaction")
	}
	if s, _ := p.Stats("j1"); s.ServiceRedactions != 2 || s.ServiceRequests != 1 {
		t.Errorf("stats %+v", s)
	}

	// A request that is already clean passes through and counts nothing.
	clean := `{"model":"m","max_tokens":100,"messages":[{"role":"user","content":"Begin."}]}`
	post(t, c, model+"/v1/messages", clean)
	if stub.bodies[1] != clean {
		t.Errorf("a clean request was changed: %s", stub.bodies[1])
	}
	if s, _ := p.Stats("j1"); s.ServiceRedactions != 2 {
		t.Errorf("a clean request was counted: %+v", s)
	}
}

func TestServiceBodyLimitsAndOptOut(t *testing.T) {
	stub, _, c, model := redactionRig(t, false)
	big := `{"x":"` + strings.Repeat("a", MaxServiceBody) + `"}`
	resp := post(t, c, model+"/v1/messages", big)
	wantBlocked(t, resp, http.StatusRequestEntityTooLarge, ReasonServiceBody)
	if len(stub.bodies) != 0 {
		t.Fatal("an oversized body reached the service")
	}
	// A service configured without redaction gets the body as sent.
	stub, p, c, model := redactionRig(t, true)
	body := `{"password":"hunter2-correct"}`
	post(t, c, model+"/v1/messages", body)
	if stub.bodies[0] != body {
		t.Fatalf("no_redaction still changed the body: %s", stub.bodies[0])
	}
	if s, _ := p.Stats("j1"); s.ServiceRedactions != 0 {
		t.Fatalf("stats %+v", s)
	}
}
