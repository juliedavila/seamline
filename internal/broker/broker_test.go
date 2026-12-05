package broker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/broker"
	"github.com/juliedavila/seamline/internal/oidc"
	"github.com/juliedavila/seamline/internal/oidc/oidctest"
)

const callerToken = "proxy-caller-token-0001"

func realm(t *testing.T, name string) *oidctest.Server {
	t.Helper()
	s := oidctest.New(name, "orders-web", "http://orders.example.test/callback", map[string]oidctest.User{
		"alice": {Password: "pw-alice", Roles: []string{"customer"}},
		"admin": {Password: "pw-admin", Roles: []string{"admin"}},
	})
	t.Cleanup(s.Close)
	return s
}

func env(extra map[string]string) func(string) (string, bool) {
	vars := map[string]string{"CALLER": callerToken, "PW_ALICE": "pw-alice", "PW_ADMIN": "pw-admin"}
	for k, v := range extra {
		vars[k] = v
	}
	return func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
}

func config(idp *oidctest.Server) broker.Config {
	return broker.Config{
		CallerTokenEnv: "CALLER",
		AllowedIssuers: []string{idp.Issuer()},
		Apps: map[string]broker.App{"orders-api": {
			Issuer: idp.Issuer(), ClientID: "orders-web", RedirectURI: "http://orders.example.test/callback",
			Personas: map[string]broker.Identity{
				"customer_basic": {Username: "alice", PasswordEnv: "PW_ALICE"},
				"admin":          {Username: "admin", PasswordEnv: "PW_ADMIN"},
			},
		}},
	}
}

func newBroker(t *testing.T, cfg broker.Config, extra map[string]string) *broker.Broker {
	t.Helper()
	b, err := broker.New(cfg, nil, broker.Options{LookupEnv: env(extra)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoginThroughTheRealFlow(t *testing.T) {
	idp := realm(t, "nonprod")
	b := newBroker(t, config(idp), nil)
	req := broker.Request{JobID: "j1", App: "orders-api", Env: "staging", Persona: "admin"}
	s, err := b.SessionFor(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	c, err := (&oidc.Verifier{Issuer: idp.Issuer(), ClientID: "orders-web"}).Verify(s.AccessToken)
	if err != nil {
		t.Fatalf("minted token does not verify: %v", err)
	}
	if c.Username != "admin" || !c.HasRole("admin") || s.Issuer != idp.Issuer() || s.ExpiresAt != c.Expires {
		t.Fatalf("session %+v claims %+v", s, c)
	}
	// A second request reuses the session rather than signing in again.
	s2, err := b.SessionFor(context.Background(), req)
	if err != nil || s2.AccessToken != s.AccessToken || idp.Logins() != 1 {
		t.Fatalf("expected one login and a cached session, got %d logins, err %v", idp.Logins(), err)
	}
}

func TestSessionNearExpiryIsRenewed(t *testing.T) {
	idp := realm(t, "nonprod")
	idp.TokenTTL = 30 * time.Second // under the one-minute margin
	b := newBroker(t, config(idp), nil)
	req := broker.Request{App: "orders-api", Env: "staging", Persona: "customer_basic"}
	for i := 0; i < 2; i++ {
		if _, err := b.SessionFor(context.Background(), req); err != nil {
			t.Fatal(err)
		}
	}
	if idp.Logins() != 2 {
		t.Fatalf("expected a fresh login each time, got %d", idp.Logins())
	}
}

func TestWrongPasswordFailsWithoutLeakingIt(t *testing.T) {
	idp := realm(t, "nonprod")
	b := newBroker(t, config(idp), map[string]string{"PW_ALICE": "not-the-password"})
	_, err := b.SessionFor(context.Background(), broker.Request{App: "orders-api", Env: "staging", Persona: "customer_basic"})
	var denied *broker.DeniedError
	if err == nil || errors.As(err, &denied) {
		t.Fatalf("expected a sign-in failure, got %v", err)
	}
	if strings.Contains(err.Error(), "not-the-password") {
		t.Fatal("error contains the password")
	}
}

func TestHardRules(t *testing.T) {
	idp, prod := realm(t, "nonprod"), realm(t, "production")

	// An app pointed at an issuer off the allowlist is refused at startup.
	cfg := config(idp)
	app := cfg.Apps["orders-api"]
	app.Issuer = prod.Issuer()
	cfg.Apps["orders-api"] = app
	if _, err := broker.New(cfg, nil, broker.Options{LookupEnv: env(nil)}); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("expected an allowlist error, got %v", err)
	}
	// So is a configuration with no allowlist at all.
	cfg = config(idp)
	cfg.AllowedIssuers = nil
	if err := cfg.Validate(); err == nil {
		t.Fatal("a configuration without an allowlist was accepted")
	}

	b := newBroker(t, config(idp), nil)
	for name, req := range map[string]broker.Request{
		"production environment": {App: "orders-api", Env: "Production", Persona: "admin"},
		"unknown app":            {App: "payments-api", Env: "staging", Persona: "admin"},
		"unknown persona":        {App: "orders-api", Env: "staging", Persona: "root"},
	} {
		_, err := b.SessionFor(context.Background(), req)
		var denied *broker.DeniedError
		if !errors.As(err, &denied) {
			t.Errorf("%s: expected a denial, got %v", name, err)
		}
	}
	if idp.Logins()+prod.Logins() != 0 {
		t.Fatal("a denied request still signed in")
	}
}

func TestMissingSecretsStopStartup(t *testing.T) {
	idp := realm(t, "nonprod")
	for _, missing := range []string{"CALLER", "PW_ADMIN"} {
		_, err := broker.New(config(idp), nil, broker.Options{LookupEnv: func(k string) (string, bool) {
			if k == missing {
				return "", false
			}
			return env(nil)(k)
		}})
		if err == nil {
			t.Errorf("started without %s", missing)
		}
	}
}

// fakeOPA answers like OPA's data API: allow only the persona named.
func fakeOPA(t *testing.T, allowPersona string, seen *[]map[string]string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Input map[string]string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if seen != nil {
			*seen = append(*seen, in.Input)
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"result": in.Input["persona"] == allowPersona})
	}))
	t.Cleanup(s.Close)
	return s
}

func TestPolicyEngineDecides(t *testing.T) {
	idp := realm(t, "nonprod")
	var seen []map[string]string
	opa := fakeOPA(t, "customer_basic", &seen)
	cfg := config(idp)
	cfg.OPAURL = opa.URL
	b := newBroker(t, cfg, nil)

	if _, err := b.SessionFor(context.Background(), broker.Request{JobID: "j1", App: "orders-api", Env: "staging", Persona: "customer_basic"}); err != nil {
		t.Fatal(err)
	}
	_, err := b.SessionFor(context.Background(), broker.Request{JobID: "j1", App: "orders-api", Env: "staging", Persona: "admin"})
	var denied *broker.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected a policy denial, got %v", err)
	}
	if idp.Logins() != 1 {
		t.Fatalf("expected one login, got %d", idp.Logins())
	}
	if seen[0]["issuer"] != idp.Issuer() || seen[0]["app"] != "orders-api" || seen[0]["env"] != "staging" {
		t.Fatalf("policy input: %v", seen[0])
	}
}

func TestPolicyEngineFailsClosed(t *testing.T) {
	idp := realm(t, "nonprod")
	cases := map[string]http.HandlerFunc{
		"error status":     func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"undefined result": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) },
		"not JSON":         func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`yes`)) },
	}
	for name, h := range cases {
		opa := httptest.NewServer(h)
		cfg := config(idp)
		cfg.OPAURL = opa.URL
		b := newBroker(t, cfg, nil)
		if _, err := b.SessionFor(context.Background(), broker.Request{App: "orders-api", Env: "staging", Persona: "admin"}); err == nil {
			t.Errorf("%s: a session was issued", name)
		}
		opa.Close()
	}
	// Unreachable engine.
	cfg := config(idp)
	cfg.OPAURL = "http://127.0.0.1:1/v1/data/x"
	b := newBroker(t, cfg, nil)
	if _, err := b.SessionFor(context.Background(), broker.Request{App: "orders-api", Env: "staging", Persona: "admin"}); err == nil {
		t.Error("a session was issued with the policy engine unreachable")
	}
	if idp.Logins() != 0 {
		t.Fatal("signed in without a policy decision")
	}
}

func post(t *testing.T, url, token string, req broker.Request) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(req)
	hreq, _ := http.NewRequest(http.MethodPost, url+"/v1/sessions", bytes.NewReader(body))
	if token != "" {
		hreq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestHTTPAPI(t *testing.T) {
	idp := realm(t, "nonprod")
	b := newBroker(t, config(idp), map[string]string{"PW_ADMIN": "wrong-secret-value"})
	srv := httptest.NewServer(b)
	defer srv.Close()
	good := broker.Request{JobID: "j1", App: "orders-api", Env: "staging", Persona: "customer_basic"}

	if status, _ := post(t, srv.URL, "", good); status != http.StatusUnauthorized {
		t.Errorf("no caller token: status %d", status)
	}
	if status, _ := post(t, srv.URL, "some-other-token-value", good); status != http.StatusUnauthorized {
		t.Errorf("wrong caller token: status %d", status)
	}
	status, out := post(t, srv.URL, callerToken, good)
	if status != http.StatusOK || out["access_token"] == "" || out["issuer"] != idp.Issuer() {
		t.Errorf("good request: status %d body %v", status, out)
	}
	status, out = post(t, srv.URL, callerToken, broker.Request{App: "orders-api", Env: "prod", Persona: "customer_basic"})
	if status != http.StatusForbidden {
		t.Errorf("production request: status %d body %v", status, out)
	}
	// A failed sign-in is a gateway error and says nothing about the identity.
	status, out = post(t, srv.URL, callerToken, broker.Request{App: "orders-api", Env: "staging", Persona: "admin"})
	raw, _ := json.Marshal(out)
	if status != http.StatusBadGateway || strings.Contains(string(raw), "wrong-secret-value") || strings.Contains(string(raw), "admin") {
		t.Errorf("failed sign-in: status %d body %s", status, raw)
	}
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("healthz: %v", err)
	}
}

func TestNegativeTests(t *testing.T) {
	idp, prod := realm(t, "nonprod"), realm(t, "production")
	// An API that trusts only the production realm, as a production app would.
	prodAPI := func(issuer string) *httptest.Server {
		v := &oidc.Verifier{Issuer: issuer}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if _, err := v.Verify(token); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(s.Close)
		return s
	}

	// A production-like API refuses the test session: the test passes.
	cfg := config(idp)
	cfg.NegativeTests = []broker.NegativeTest{{App: "orders-api", Env: "staging", Persona: "admin", URL: prodAPI(prod.Issuer()).URL + "/whoami"}}
	results, err := newBroker(t, cfg, nil).RunNegativeTests(context.Background())
	if err != nil || len(results) != 1 || !results[0].Refused || results[0].Status != http.StatusUnauthorized {
		t.Fatalf("expected a refusal, got %+v, err %v", results, err)
	}

	// An API that wrongly trusts the test realm accepts it: the test fails.
	cfg.NegativeTests[0].URL = prodAPI(idp.Issuer()).URL + "/whoami"
	results, err = newBroker(t, cfg, nil).RunNegativeTests(context.Background())
	if err == nil || results[0].Refused || results[0].Status != http.StatusOK {
		t.Fatalf("expected a failure, got %+v, err %v", results, err)
	}

	// An unreachable endpoint is not a refusal.
	cfg.NegativeTests[0].URL = "http://127.0.0.1:1/whoami"
	results, err = newBroker(t, cfg, nil).RunNegativeTests(context.Background())
	if err == nil || results[0].Refused || results[0].Error == "" {
		t.Fatalf("expected an error, got %+v, err %v", results, err)
	}

	// No tests configured is a failure too.
	cfg.NegativeTests = nil
	if _, err := newBroker(t, cfg, nil).RunNegativeTests(context.Background()); err == nil {
		t.Fatal("an empty negative test run passed")
	}
}
