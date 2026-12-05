package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Claim: a service reached over HTTPS is intercepted, never tunnelled blind,
// even for a job that neither intercepts nor tunnels its targets: the path
// rules apply and the proxy attaches the credential.
func TestAServiceCallOverHTTPSIsInterceptedAndGetsTheCredential(t *testing.T) {
	stub := &modelStub{}
	model, modelRoots := tlsUpstream(t, stub)
	cfg := Config{
		Services: map[string]Service{"model": {Host: hostOf(t, model.URL), Header: "x-api-key", ValueEnv: "MODEL_KEY",
			PathPrefixes: []string{"/v1/messages"}, AllowLoopback: true}},
		Jobs: []Policy{{JobID: "j1", MaxRequests: 10, TokenSHA256: hashToken("t1"), AllowedHosts: []string{"app.example.test:443"},
			Services: []string{"model"}, ServiceRequests: 5}},
	}
	p, err := NewWithOptions(cfg, nil, Options{UpstreamRoots: modelRoots, LookupEnv: env(map[string]string{"MODEL_KEY": "sk-model-secret"})})
	if err != nil {
		t.Fatal(err)
	}
	if p.CACertPEM() == nil {
		t.Fatal("a proxy with a service has no CA to intercept the service's TLS with")
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	c := trustingClient(t, srv.URL, "j1", "t1", caPool(t, p))

	resp, body := do(t, c, "POST", model.URL+"/v1/messages", map[string]string{"x-api-key": "plugin-supplied"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if got := stub.seen[0].Get("x-api-key"); got != "sk-model-secret" {
		t.Fatalf("the service saw the key %q", got)
	}
	if resp.Header.Get("X-Debug-Key") != "" {
		t.Fatal("the service's key came back to the plugin")
	}
	resp, _ = do(t, c, "POST", model.URL+"/v1/files", nil)
	wantBlocked(t, resp, http.StatusForbidden, ReasonServicePath)
	if len(stub.seen) != 1 {
		t.Fatalf("a call outside the service's paths reached it: %v", stub.path)
	}
}

// Claim: a service call made without TLS is refused before anything is sent,
// so the credential never crosses the network in the clear, and the refusal
// does not use up the service budget.
func TestAServiceCallWithoutTLSIsRefused(t *testing.T) {
	stub := &modelStub{}
	model := httptest.NewServer(stub)
	t.Cleanup(model.Close)
	cfg := Config{
		Services: map[string]Service{"model": {Host: hostOf(t, model.URL), Header: "x-api-key", ValueEnv: "MODEL_KEY",
			PathPrefixes: []string{"/v1/messages"}, AllowLoopback: true}},
		Jobs: []Policy{{JobID: "j1", MaxRequests: 10, TokenSHA256: hashToken("t1"), AllowedHosts: []string{"app.example.test:443"},
			Services: []string{"model"}, ServiceRequests: 1}},
	}
	p, err := NewWithOptions(cfg, nil, Options{LookupEnv: env(map[string]string{"MODEL_KEY": "sk-model-secret"})})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	c := clientFor(t, srv.URL, "j1", "t1")
	for i := 0; i < 3; i++ {
		resp, _ := do(t, c, "POST", model.URL+"/v1/messages", nil)
		wantBlocked(t, resp, http.StatusForbidden, ReasonServiceNeedsTLS)
	}
	if len(stub.seen) != 0 {
		t.Fatalf("a call without TLS reached the service: %v", stub.path)
	}
}

// Claim: a service whose host has a port and no name stops the proxy from
// starting.
func TestAServiceWithNoHostNameStopsStartup(t *testing.T) {
	cfg := Config{
		Services: map[string]Service{"model": {Host: ":443", Header: "x-api-key", ValueEnv: "MODEL_KEY", PathPrefixes: []string{"/v1/messages"}}},
		Jobs:     []Policy{{JobID: "j1", MaxRequests: 10, TokenSHA256: hashToken("t1"), AllowedHosts: []string{"app.example.test:443"}}},
	}
	_, err := NewWithOptions(cfg, nil, Options{LookupEnv: env(map[string]string{"MODEL_KEY": "sk-model-secret"})})
	if err == nil {
		t.Fatal("the proxy started with a service that names no host")
	}
	if !strings.Contains(err.Error(), "empty host") {
		t.Fatalf("error %q does not say the host is empty", err)
	}
}

// Claim: a request body of exactly the size limit reaches the service whole,
// and one byte more is refused.
func TestAServiceBodyOfExactlyTheLimitIsForwarded(t *testing.T) {
	stub, _, c, model := redactionRig(t, true)
	const wrapper = len(`{"x":""}`)
	atLimit := `{"x":"` + strings.Repeat("a", MaxServiceBody-wrapper) + `"}`
	if resp := post(t, c, model+"/v1/messages", atLimit); resp.StatusCode != http.StatusOK {
		t.Fatalf("a body of exactly the limit: status %d (%s)", resp.StatusCode, resp.Header.Get("X-Seamline-Block-Reason"))
	}
	if len(stub.bodies) != 1 || len(stub.bodies[0]) != MaxServiceBody || !stub.sizeOK[0] {
		t.Fatalf("the service received %d bodies; the first is not the %d bytes sent", len(stub.bodies), MaxServiceBody)
	}
	over := `{"x":"` + strings.Repeat("a", MaxServiceBody-wrapper+1) + `"}`
	wantBlocked(t, post(t, c, model+"/v1/messages", over), http.StatusRequestEntityTooLarge, ReasonServiceBody)
	if len(stub.bodies) != 1 {
		t.Fatal("a body one byte over the limit reached the service")
	}
}
