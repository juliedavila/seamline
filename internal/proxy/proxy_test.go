package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func hashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// startProxy runs a proxy with the given jobs and returns its URL.
func startProxy(t *testing.T, jobs ...Policy) string {
	t.Helper()
	p, err := New(Config{Jobs: jobs}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv.URL
}

// clientFor returns an HTTP client that uses the proxy as the given job.
func clientFor(t *testing.T, proxyURL, jobID, token string) *http.Client {
	t.Helper()
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	if jobID != "" {
		u.User = url.UserPassword(jobID, token)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test servers only
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// A proxy that never answers fails the test; it does not hang it.
		Timeout: 20 * time.Second,
	}
}

func echoServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			w.Header().Add("X-Echo-Header-Names", k)
		}
		_, _ = io.WriteString(w, r.Method+" "+r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, c *http.Client, method, target string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func wantBlocked(t *testing.T, resp *http.Response, status int, reason string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d", resp.StatusCode, status)
	}
	if got := resp.Header.Get("X-Seamline-Block-Reason"); got != reason {
		t.Fatalf("block reason = %q, want %q", got, reason)
	}
}

func TestAllowedRequestPasses(t *testing.T) {
	up := echoServer(t)
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true})
	resp, body := do(t, clientFor(t, px, "j1", "t1"), "GET", up.URL+"/orders", nil)
	if resp.StatusCode != http.StatusOK || body != "GET /orders" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func TestAuthenticationRequired(t *testing.T) {
	up := echoServer(t)
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true})
	cases := map[string]*http.Client{
		"no credentials": clientFor(t, px, "", ""),
		"wrong token":    clientFor(t, px, "j1", "nope"),
		"wrong job id":   clientFor(t, px, "other", "t1"),
	}
	for name, c := range cases {
		resp, _ := do(t, c, "GET", up.URL+"/", nil)
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: status = %d, want 407", name, resp.StatusCode)
		}
	}
}

func TestOutOfScopeHostBlocked(t *testing.T) {
	in, out := echoServer(t), echoServer(t)
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, in.URL)}, AllowLoopback: true})
	resp, _ := do(t, clientFor(t, px, "j1", "t1"), "GET", out.URL+"/", nil)
	wantBlocked(t, resp, 403, ReasonHostNotInScope)
}

func TestJobsAreIsolated(t *testing.T) {
	a, b := echoServer(t), echoServer(t)
	px := startProxy(t,
		Policy{JobID: "a", MaxRequests: 1000000, TokenSHA256: hashToken("ta"), AllowedHosts: []string{hostOf(t, a.URL)}, AllowLoopback: true},
		Policy{JobID: "b", MaxRequests: 1000000, TokenSHA256: hashToken("tb"), AllowedHosts: []string{hostOf(t, b.URL)}, AllowLoopback: true})
	resp, _ := do(t, clientFor(t, px, "a", "ta"), "GET", b.URL+"/", nil)
	wantBlocked(t, resp, 403, ReasonHostNotInScope)
	if resp, _ := do(t, clientFor(t, px, "b", "tb"), "GET", b.URL+"/", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("job b on its own host: status %d", resp.StatusCode)
	}
}

func TestMethodAndPathRules(t *testing.T) {
	up := echoServer(t)
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true,
		DenyPaths: []string{"/logout", "/account/close"}})
	c := clientFor(t, px, "j1", "t1")

	resp, _ := do(t, c, "DELETE", up.URL+"/orders/1", nil)
	wantBlocked(t, resp, 403, ReasonMethodNotAllowed)

	for _, p := range []string{"/logout", "/logout/now", "/x/../logout", "/LOGOUT", "/account/close", "/a%2F..%2Flogout"} {
		resp, _ := do(t, c, "GET", up.URL+p, nil)
		wantBlocked(t, resp, 403, ReasonPathDenied)
	}
	if resp, _ := do(t, c, "GET", up.URL+"/logout2", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("/logout2 should not match /logout: status %d", resp.StatusCode)
	}
}

func TestBudget(t *testing.T) {
	up := echoServer(t)
	px := startProxy(t, Policy{JobID: "j1", TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true, MaxRequests: 2})
	c := clientFor(t, px, "j1", "t1")
	for i := 0; i < 2; i++ {
		if resp, _ := do(t, c, "GET", up.URL+"/", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
	}
	resp, _ := do(t, c, "GET", up.URL+"/", nil)
	wantBlocked(t, resp, 429, ReasonBudgetExhausted)
}

func TestHarnessHeadersNeverReachTarget(t *testing.T) {
	up := echoServer(t)
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true})
	resp, _ := do(t, clientFor(t, px, "j1", "t1"), "GET", up.URL+"/", map[string]string{
		"X-Seamline-Internal": "anything", "X-Kept": "yes"})
	names := strings.ToLower(strings.Join(resp.Header.Values("X-Echo-Header-Names"), ","))
	for _, banned := range []string{"proxy-authorization", "x-seamline-internal"} {
		if strings.Contains(names, banned) {
			t.Errorf("target received %s", banned)
		}
	}
	if !strings.Contains(names, "x-kept") {
		t.Errorf("ordinary header was dropped: %s", names)
	}
}

func TestLoopbackBlockedByDefault(t *testing.T) {
	up := echoServer(t)
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{hostOf(t, up.URL)}})
	resp, _ := do(t, clientFor(t, px, "j1", "t1"), "GET", up.URL+"/", nil)
	wantBlocked(t, resp, 403, ReasonAddressBlocked)
}

func TestMetadataAddressBlockedEvenWhenAllowlisted(t *testing.T) {
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{"169.254.169.254:80"}, AllowLoopback: true})
	resp, _ := do(t, clientFor(t, px, "j1", "t1"), "GET", "http://169.254.169.254/latest/meta-data/", nil)
	wantBlocked(t, resp, 403, ReasonAddressBlocked)
}

func TestIPAllowed(t *testing.T) {
	cases := []struct {
		ip       string
		loopback bool
		want     bool
	}{
		{"10.1.2.3", false, true},
		{"203.0.113.9", false, true},
		{"127.0.0.1", false, false},
		{"127.0.0.1", true, true},
		{"::1", false, false},
		{"169.254.169.254", true, false},
		{"::ffff:169.254.169.254", true, false},
		{"fe80::1", true, false},
		{"fd00:ec2::254", true, false},
		{"0.0.0.0", true, false},
		{"224.0.0.1", true, false},
	}
	for _, c := range cases {
		if got := ipAllowed(netip.MustParseAddr(c.ip), c.loopback); got != c.want {
			t.Errorf("ipAllowed(%s, loopback=%v) = %v, want %v", c.ip, c.loopback, got, c.want)
		}
	}
}

func TestTunnel(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secure "+r.URL.Path)
	}))
	t.Cleanup(up.Close)
	host := hostOf(t, up.URL)

	denied := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{host}, AllowLoopback: true})
	if _, err := clientFor(t, denied, "j1", "t1").Get(up.URL + "/x"); err == nil {
		t.Fatal("tunnel should be refused when allow_tunnel is off")
	}

	allowed := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("t1"),
		AllowedHosts: []string{host}, AllowLoopback: true, AllowTunnel: true})
	resp, body := do(t, clientFor(t, allowed, "j1", "t1"), "GET", up.URL+"/x", nil)
	if resp.StatusCode != http.StatusOK || body != "secure /x" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}

	other := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	if _, err := clientFor(t, allowed, "j1", "t1").Get(other.URL + "/"); err == nil {
		t.Fatal("tunnel to an out-of-scope host should be refused")
	}
}

func TestConfigValidation(t *testing.T) {
	good := Policy{JobID: "j", MaxRequests: 1000000, TokenSHA256: hashToken("t"), AllowedHosts: []string{"app.example.test:443"}}
	if err := (Config{Jobs: []Policy{good}}).Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := map[string]Config{
		"no jobs":         {},
		"no job id":       {Jobs: []Policy{{MaxRequests: 1000000, TokenSHA256: hashToken("t"), AllowedHosts: []string{"a.example.test:443"}}}},
		"plaintext token": {Jobs: []Policy{{JobID: "j", TokenSHA256: "secret", AllowedHosts: []string{"a.example.test:443"}}}},
		"host sans port":  {Jobs: []Policy{{JobID: "j", TokenSHA256: hashToken("t"), AllowedHosts: []string{"a.example.test"}}}},
		"no hosts":        {Jobs: []Policy{{JobID: "j", TokenSHA256: hashToken("t")}}},
		"shared token":    {Jobs: []Policy{good, {JobID: "k", TokenSHA256: hashToken("t"), AllowedHosts: []string{"b.example.test:443"}}}},
		"relative deny":   {Jobs: []Policy{{JobID: "j", MaxRequests: 1000000, TokenSHA256: hashToken("t"), AllowedHosts: []string{"a.example.test:443"}, DenyPaths: []string{"logout"}}}},
	}
	for name, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
