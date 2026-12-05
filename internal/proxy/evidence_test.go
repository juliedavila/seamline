package proxy

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBuffer collects the proxy's log for a test to read.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// stripLines returns the log lines that record a response header being
// removed.
func stripLines(log string) []string {
	var lines []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "decision=strip") {
			lines = append(lines, line)
		}
	}
	return lines
}

// Claim: a persona's request is counted by how the app answered: 2xx and
// 3xx as authenticated, 401 and 403 as rejected, anything else as other.
func TestPersonaStatsSortResponsesByStatus(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		w.WriteHeader(status)
	}))
	t.Cleanup(up.Close)
	p, px := startProxyWith(t, Options{LookupEnv: sessions}, personaJob(hostOf(t, up.URL), nil))
	c := clientFor(t, px, "j1", "t1")
	for _, status := range []string{"200", "302", "399", "400", "401", "403", "404", "500"} {
		do(t, c, "GET", up.URL+"/"+status, map[string]string{PersonaHeader: "customer_basic"})
	}
	st, _ := p.Stats("j1")
	if got, want := st.Personas["customer_basic"], (PersonaStats{Authenticated: 3, Rejected: 2, Other: 3}); got != want {
		t.Fatalf("stats %+v, want %+v", got, want)
	}
	if got := st.Personas["customer_other"]; got != (PersonaStats{}) {
		t.Fatalf("a persona that made no request has stats %+v", got)
	}
	if st.Requests != 8 {
		t.Fatalf("requests = %d, want 8", st.Requests)
	}
}

// Claim: a credential of eight characters is long enough to be looked for
// in response headers, and one of seven is not.
func TestAnEightCharacterCredentialIsLookedFor(t *testing.T) {
	h := http.Header{"X-Debug": {"key=abcd1234"}, "X-Other": {"abcd123"}}
	if got := dropHeadersCarrying(h, "abcd1234"); len(got) != 1 || got[0] != "X-Debug" || h.Get("X-Debug") != "" {
		t.Fatalf("dropped %v, left %v; want X-Debug dropped", got, h)
	}
	h = http.Header{"X-Debug": {"key=abcd123"}}
	if got := dropHeadersCarrying(h, "abcd123"); len(got) != 0 || h.Get("X-Debug") == "" {
		t.Fatalf("a seven-character value was searched for: dropped %v", got)
	}
}

// Claim: a credential that comes back URL-escaped, and only so, is still
// found and removed.
func TestACredentialEchoedOnlyInURLEscapedFormIsRemoved(t *testing.T) {
	const secret = "tok/en+val=ue 1"
	h := http.Header{
		"Location": {"/next?session=" + url.QueryEscape(secret)},
		"X-Kept":   {"tok-en-val-ue-1"},
	}
	if strings.Contains(h.Get("Location"), secret) {
		t.Fatal("the test's secret reads the same escaped; pick one that does not")
	}
	got := dropHeadersCarrying(h, secret)
	if len(got) != 1 || got[0] != "Location" || len(h) != 1 || h.Get("X-Kept") == "" {
		t.Fatalf("dropped %v, left %v; want only Location dropped", got, h)
	}
}

// Claim: the log records a removed response header when an app echoes a
// persona's session, and records nothing of the kind when it does not.
func TestTheLogRecordsAnEchoedSessionOnlyWhenOneWasEchoed(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/echo" {
			w.Header().Set("X-Debug-Auth", r.Header.Get("Authorization"))
		}
	}))
	t.Cleanup(up.Close)
	logged := &logBuffer{}
	p, err := NewWithOptions(Config{Jobs: []Policy{personaJob(hostOf(t, up.URL), nil)}},
		slog.New(slog.NewTextHandler(logged, nil)), Options{LookupEnv: sessions})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	c := clientFor(t, srv.URL, "j1", "t1")

	do(t, c, "GET", up.URL+"/plain", map[string]string{PersonaHeader: "customer_basic"})
	if lines := stripLines(logged.String()); len(lines) != 0 {
		t.Fatalf("nothing was echoed, yet the log says a header was removed: %v", lines)
	}
	resp, _ := do(t, c, "GET", up.URL+"/echo", map[string]string{PersonaHeader: "customer_basic"})
	if resp.Header.Get("X-Debug-Auth") != "" {
		t.Fatal("the echoed session reached the plugin")
	}
	lines := stripLines(logged.String())
	if len(lines) != 1 || !strings.Contains(lines[0], "X-Debug-Auth") || !strings.Contains(lines[0], "persona=customer_basic") {
		t.Fatalf("log lines for the removed header: %v", lines)
	}
	if strings.Contains(logged.String(), "secret-basic") {
		t.Fatal("the log holds the session value")
	}
}

// Claim: the log records a removed response header when a service echoes
// its credential, and records nothing of the kind when it does not.
func TestTheLogRecordsAnEchoedServiceCredentialOnlyWhenOneWasEchoed(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/v1/messages/echo" {
			w.Header().Set("X-Debug-Key", r.Header.Get("x-api-key"))
		}
	}))
	t.Cleanup(model.Close)
	logged := &logBuffer{}
	cfg := Config{
		Services: map[string]Service{"model": {Host: hostOf(t, model.URL), Header: "x-api-key", ValueEnv: "MODEL_KEY",
			PathPrefixes: []string{"/v1/messages"}, AllowLoopback: true, PlainHTTP: true}},
		Jobs: []Policy{{JobID: "j1", MaxRequests: 10, TokenSHA256: hashToken("t1"), AllowedHosts: []string{"app.example.test:443"},
			Services: []string{"model"}, ServiceRequests: 5}},
	}
	p, err := NewWithOptions(cfg, slog.New(slog.NewTextHandler(logged, nil)),
		Options{LookupEnv: env(map[string]string{"MODEL_KEY": "sk-model-secret"})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	c := clientFor(t, srv.URL, "j1", "t1")

	post(t, c, model.URL+"/v1/messages", `{"a":1}`)
	if lines := stripLines(logged.String()); len(lines) != 0 {
		t.Fatalf("nothing was echoed, yet the log says a header was removed: %v", lines)
	}
	if resp := post(t, c, model.URL+"/v1/messages/echo", `{"a":1}`); resp.Header.Get("X-Debug-Key") != "" {
		t.Fatal("the echoed service credential reached the plugin")
	}
	lines := stripLines(logged.String())
	if len(lines) != 1 || !strings.Contains(lines[0], "X-Debug-Key") || !strings.Contains(lines[0], "service=model") {
		t.Fatalf("log lines for the removed header: %v", lines)
	}
	if strings.Contains(logged.String(), "sk-model-secret") {
		t.Fatal("the log holds the service credential")
	}
}

// Claim: certificates the proxy makes are valid for a client whose clock
// runs a few minutes behind; the CA lasts about a month and a host's
// certificate about a day.
func TestProxyCertificatesAllowForClockSkewAndAreShortLived(t *testing.T) {
	before := time.Now()
	ca, err := newCA([]string{"app.example.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.leafFor("app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	host, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(ca.CertPEM())
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		cert     *x509.Certificate
		lifetime time.Duration
	}{
		"CA":   {root, 30 * 24 * time.Hour},
		"host": {host, 24 * time.Hour},
	} {
		if skew := before.Sub(c.cert.NotBefore); skew < 4*time.Minute || skew > 6*time.Minute {
			t.Errorf("%s certificate starts %v before it was made, want about five minutes", name, skew)
		}
		if left := c.cert.NotAfter.Sub(before); left < c.lifetime-time.Hour || left > c.lifetime+time.Hour {
			t.Errorf("%s certificate lasts %v, want about %v", name, left, c.lifetime)
		}
	}
}

// Claim: the proxy does not wait without limit on a target that sends no
// response headers, on an idle connection, or on a broker that never
// answers. The limits are read from the clients the proxy builds, because
// waiting them out would take a minute.
func TestWaitsOnTargetsAndTheBrokerHaveTimeLimits(t *testing.T) {
	p, err := NewWithOptions(brokerConfig("app.example.test:443", "http://broker.example.test:8090", "http://idp.example.test/realms/nonprod"),
		nil, Options{LookupEnv: env(map[string]string{"BROKER_TOKEN": "proxy-to-broker"})})
	if err != nil {
		t.Fatal(err)
	}
	j := p.jobs[hashToken("t1")]
	if j == nil {
		t.Fatal("the job was not built")
	}
	for name, limit := range map[string]time.Duration{
		"response headers from a target": j.transport.ResponseHeaderTimeout,
		"an idle connection to a target": j.transport.IdleConnTimeout,
		"an answer from the broker":      p.brokerHTTP.Timeout,
	} {
		if limit < time.Second || limit > 2*time.Minute {
			t.Errorf("the wait for %s is limited to %v, want between a second and two minutes", name, limit)
		}
	}
}

// Claim: a private CA is added to the system's certificate authorities, not
// put in their place.
func TestAPrivateCAIsAddedToTheSystemRoots(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})
	t.Setenv("TEST_UPSTREAM_CA", string(ca))
	pool, err := UpstreamRoots("env:TEST_UPSTREAM_CA")
	if err != nil {
		t.Fatal(err)
	}
	want, err := x509.SystemCertPool()
	if err != nil || want == nil {
		t.Skip("this machine has no system certificate pool to compare with")
	}
	want.AppendCertsFromPEM(ca)
	if !pool.Equal(want) {
		t.Fatal("the pool is not the system roots plus the private CA")
	}
	alone := x509.NewCertPool()
	alone.AppendCertsFromPEM(ca)
	if alone.Equal(want) {
		t.Skip("this machine's system pool is empty, so the two cases cannot be told apart")
	}
}
