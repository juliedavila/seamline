package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func startProxyWith(t *testing.T, opts Options, jobs ...Policy) (*Proxy, string) {
	t.Helper()
	p, err := NewWithOptions(Config{Jobs: jobs}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv.URL
}

// recorder is an upstream that remembers the Authorization header of every
// request and tries to set a cookie.
type recorder struct {
	mu   sync.Mutex
	auth []string
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec.mu.Lock()
	rec.auth = append(rec.auth, r.Header.Get("Authorization"))
	rec.mu.Unlock()
	w.Header().Add("Set-Cookie", "sid=upstream-session; Path=/")
	if r.Header.Get("Authorization") == "" {
		w.WriteHeader(http.StatusUnauthorized)
	}
	_, _ = io.WriteString(w, r.Method+" "+r.URL.Path)
}

func (rec *recorder) last() string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.auth) == 0 {
		return "<no request>"
	}
	return rec.auth[len(rec.auth)-1]
}

func tlsUpstream(t *testing.T, h http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

// trustingClient uses the proxy as the given job and trusts only roots.
func trustingClient(t *testing.T, proxyURL, jobID, token string, roots *x509.CertPool) *http.Client {
	t.Helper()
	u, _ := url.Parse(proxyURL)
	u.User = url.UserPassword(jobID, token)
	return &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(u),
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}, Timeout: 20 * time.Second}
}

func caPool(t *testing.T, p *Proxy) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p.CACertPEM()) {
		t.Fatal("proxy has no CA certificate")
	}
	return pool
}

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestInterceptAppliesRulesToHTTPS(t *testing.T) {
	up, upRoots := tlsUpstream(t, &recorder{})
	p, px := startProxyWith(t, Options{UpstreamRoots: upRoots}, Policy{
		JobID: "j1", TokenSHA256: hashToken("t1"), AllowedHosts: []string{hostOf(t, up.URL)},
		AllowLoopback: true, InterceptTLS: true, DenyPaths: []string{"/logout"}, MaxRequests: 3,
	})
	c := trustingClient(t, px, "j1", "t1", caPool(t, p))

	resp, body := do(t, c, "GET", up.URL+"/orders", nil)
	if resp.StatusCode != http.StatusUnauthorized || body != "GET /orders" {
		t.Fatalf("in-scope HTTPS request: %d %q", resp.StatusCode, body)
	}
	resp, _ = do(t, c, "GET", up.URL+"/x/../logout", nil)
	wantBlocked(t, resp, 403, ReasonPathDenied)
	resp, _ = do(t, c, "DELETE", up.URL+"/orders/1", nil)
	wantBlocked(t, resp, 403, ReasonMethodNotAllowed)

	// Blocked requests did not spend budget; two more are allowed, then none.
	do(t, c, "GET", up.URL+"/a", nil)
	do(t, c, "GET", up.URL+"/b", nil)
	resp, _ = do(t, c, "GET", up.URL+"/c", nil)
	wantBlocked(t, resp, 429, ReasonBudgetExhausted)
}

func TestInterceptNeedsTrustInTheProxyCA(t *testing.T) {
	up, upRoots := tlsUpstream(t, &recorder{})
	_, px := startProxyWith(t, Options{UpstreamRoots: upRoots}, Policy{
		JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"), AllowedHosts: []string{hostOf(t, up.URL)},
		AllowLoopback: true, InterceptTLS: true,
	})
	// This client trusts the upstream's own certificate but not the proxy's CA.
	if _, err := trustingClient(t, px, "j1", "t1", upRoots).Get(up.URL + "/"); err == nil {
		t.Fatal("a client that does not trust the proxy CA should fail the handshake")
	}
}

func TestInterceptVerifiesTheUpstreamCertificate(t *testing.T) {
	up, _ := tlsUpstream(t, &recorder{})
	p, px := startProxyWith(t, Options{UpstreamRoots: x509.NewCertPool()}, Policy{
		JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"), AllowedHosts: []string{hostOf(t, up.URL)},
		AllowLoopback: true, InterceptTLS: true,
	})
	resp, _ := do(t, trustingClient(t, px, "j1", "t1", caPool(t, p)), "GET", up.URL+"/", nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("untrusted upstream certificate: status %d, want 502", resp.StatusCode)
	}
}

func TestInterceptRejectsAMismatchedHostHeader(t *testing.T) {
	up, upRoots := tlsUpstream(t, &recorder{})
	p, px := startProxyWith(t, Options{UpstreamRoots: upRoots}, Policy{
		JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"), AllowedHosts: []string{hostOf(t, up.URL)},
		AllowLoopback: true, InterceptTLS: true,
	})
	req, _ := http.NewRequest(http.MethodGet, up.URL+"/", nil)
	req.Host = "other.example.test"
	resp, err := trustingClient(t, px, "j1", "t1", caPool(t, p)).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	wantBlocked(t, resp, 403, ReasonHostNotInScope)
}

func TestCAIsConstrainedToHostsInScope(t *testing.T) {
	ca, err := newCA([]string{"app.example.test:443", "127.0.0.1:8443"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.CertPEM())

	verify := func(host string) error {
		leaf, err := ca.leafFor(host)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(leaf.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		_, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: host})
		return err
	}
	for _, host := range []string{"app.example.test", "127.0.0.1"} {
		if err := verify(host); err != nil {
			t.Errorf("in-scope %s should verify: %v", host, err)
		}
	}
	for _, host := range []string{"bank.example.test", "example.test", "10.0.0.1", "::1"} {
		if err := verify(host); err == nil {
			t.Errorf("out-of-scope %s verified; the CA is not constrained", host)
		}
	}

	// With no DNS names in scope, no DNS name may verify at all.
	ipOnly, _ := newCA([]string{"127.0.0.1:8443"})
	roots = x509.NewCertPool()
	roots.AppendCertsFromPEM(ipOnly.CertPEM())
	leaf, _ := ipOnly.leafFor("app.example.test")
	cert, _ := x509.ParseCertificate(leaf.Certificate[0])
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "app.example.test"}); err == nil {
		t.Error("an IP-only CA issued a certificate that verifies for a DNS name")
	}
}

func personaJob(host string, extra func(*Policy)) Policy {
	p := Policy{
		JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"), AllowedHosts: []string{host}, AllowLoopback: true,
		Personas: map[string]Persona{
			"customer_basic": {Header: "Authorization", Prefix: "Bearer ", ValueEnv: "S_BASIC"},
			"customer_other": {Header: "Authorization", Prefix: "Bearer ", ValueEnv: "S_OTHER"},
		},
	}
	if extra != nil {
		extra(&p)
	}
	return p
}

var sessions = env(map[string]string{"S_BASIC": "secret-basic", "S_OTHER": "secret-other"})

func TestPersonaInjection(t *testing.T) {
	rec := &recorder{}
	up := httptest.NewServer(rec)
	t.Cleanup(up.Close)
	_, px := startProxyWith(t, Options{LookupEnv: sessions}, personaJob(hostOf(t, up.URL), nil))
	c := clientFor(t, px, "j1", "t1")

	resp, _ := do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "customer_basic"})
	if resp.StatusCode != http.StatusOK || rec.last() != "Bearer secret-basic" {
		t.Fatalf("status %d, upstream saw %q", resp.StatusCode, rec.last())
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Error("a session cookie set by the app reached the plugin")
	}

	do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "customer_other"})
	if rec.last() != "Bearer secret-other" {
		t.Fatalf("persona swap: upstream saw %q", rec.last())
	}

	// A plugin's own credential for a harness-managed header is dropped.
	do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "customer_basic", "Authorization": "Bearer plugin-supplied"})
	if rec.last() != "Bearer secret-basic" {
		t.Fatalf("plugin-supplied credential was forwarded: %q", rec.last())
	}
	do(t, c, "GET", up.URL+"/a", map[string]string{"Authorization": "Bearer plugin-supplied"})
	if rec.last() != "" {
		t.Fatalf("with no persona the request should be unauthenticated, upstream saw %q", rec.last())
	}

	resp, _ = do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "admin"})
	wantBlocked(t, resp, 403, ReasonPersonaUnknown)
}

func TestDefaultPersonaAndHostBinding(t *testing.T) {
	recA, recB := &recorder{}, &recorder{}
	a, b := httptest.NewServer(recA), httptest.NewServer(recB)
	t.Cleanup(a.Close)
	t.Cleanup(b.Close)
	hostA, hostB := hostOf(t, a.URL), hostOf(t, b.URL)

	_, px := startProxyWith(t, Options{LookupEnv: sessions}, Policy{
		JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"), AllowedHosts: []string{hostA, hostB}, AllowLoopback: true,
		DefaultPersona: "customer_basic",
		Personas: map[string]Persona{
			"customer_basic": {Header: "Authorization", Prefix: "Bearer ", ValueEnv: "S_BASIC", Hosts: []string{hostA}},
		},
	})
	c := clientFor(t, px, "j1", "t1")

	do(t, c, "GET", a.URL+"/", nil)
	if recA.last() != "Bearer secret-basic" {
		t.Fatalf("default persona not applied: %q", recA.last())
	}
	resp, _ := do(t, c, "GET", b.URL+"/", nil)
	wantBlocked(t, resp, 403, ReasonPersonaWrongHost)
	if recB.last() != "<no request>" {
		t.Fatal("a session bound to one host was sent to another")
	}
}

func TestPersonaOverInterceptedTLSAndStats(t *testing.T) {
	rec := &recorder{}
	up, upRoots := tlsUpstream(t, rec)
	p, px := startProxyWith(t, Options{UpstreamRoots: upRoots, LookupEnv: sessions},
		personaJob(hostOf(t, up.URL), func(pol *Policy) { pol.InterceptTLS = true }))
	c := trustingClient(t, px, "j1", "t1", caPool(t, p))

	do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: "customer_basic"})
	do(t, c, "GET", up.URL+"/b", map[string]string{PersonaHeader: "customer_basic"})
	if rec.last() != "Bearer secret-basic" {
		t.Fatalf("upstream saw %q over intercepted TLS", rec.last())
	}

	st, ok := p.Stats("j1")
	if !ok || st.Requests != 2 || st.Personas["customer_basic"].Authenticated != 2 || st.Personas["customer_other"].Authenticated != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestLocalEndpoints(t *testing.T) {
	up, upRoots := tlsUpstream(t, &recorder{})
	p, px := startProxyWith(t, Options{UpstreamRoots: upRoots, LookupEnv: sessions},
		personaJob(hostOf(t, up.URL), func(pol *Policy) { pol.InterceptTLS = true }))

	resp, err := http.Get(px + "/.seamline/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(pem) != string(p.CACertPEM()) || !strings.Contains(string(pem), "BEGIN CERTIFICATE") {
		t.Fatal("ca.pem endpoint did not return the CA certificate")
	}
	if strings.Contains(string(pem), "PRIVATE KEY") {
		t.Fatal("ca.pem endpoint leaked a private key")
	}

	if resp, _ := http.Get(px + "/.seamline/stats"); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("stats without credentials: %d, want 407", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, px+"/.seamline/stats", nil)
	req.Header.Set("Proxy-Authorization", "Basic ajE6dDE=") // j1:t1
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st Stats
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil || st.JobID != "j1" {
		t.Fatalf("stats: %v %+v", err, st)
	}
	body, _ := json.Marshal(st)
	if strings.Contains(string(body), "secret-") {
		t.Fatal("stats leaked a session value")
	}
}

func TestPersonaConfigIsValidated(t *testing.T) {
	base := func() Policy { return personaJob("app.example.test:443", nil) }
	bad := map[string]func(*Policy){
		"handle not lowercase":      func(p *Policy) { p.Personas["Admin"] = p.Personas["customer_basic"] },
		"no value_env":              func(p *Policy) { p.Personas["x"] = Persona{Header: "Authorization"} },
		"forbidden header":          func(p *Policy) { p.Personas["x"] = Persona{Header: "Host", ValueEnv: "S_BASIC"} },
		"harness header":            func(p *Policy) { p.Personas["x"] = Persona{Header: "X-Seamline-Persona", ValueEnv: "S_BASIC"} },
		"undefined default persona": func(p *Policy) { p.DefaultPersona = "nobody" },
		"host without port": func(p *Policy) {
			p.Personas["x"] = Persona{Header: "Cookie", ValueEnv: "S_BASIC", Hosts: []string{"app.example.test"}}
		},
	}
	for name, mutate := range bad {
		pol := base()
		mutate(&pol)
		if err := (Config{Jobs: []Policy{pol}}).Validate(); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}

	// A session whose environment variable is missing stops the proxy from starting.
	if _, err := NewWithOptions(Config{Jobs: []Policy{base()}}, nil, Options{LookupEnv: env(nil)}); err == nil {
		t.Error("missing session variable: expected an error")
	}
	// A persona cannot be bound to a host outside the job's scope.
	pol := base()
	pol.Personas["x"] = Persona{Header: "Cookie", ValueEnv: "S_BASIC", Hosts: []string{"elsewhere.example.test:443"}}
	if _, err := NewWithOptions(Config{Jobs: []Policy{pol}}, nil, Options{LookupEnv: sessions}); err == nil {
		t.Error("persona host outside scope: expected an error")
	}
}
