package proof

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/broker"
	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/oidc/oidctest"
	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/personaswap"
	"github.com/juliedavila/seamline/internal/proxy"
)

// Claim: with real sign-ins in place of placeholder tokens, the whole chain
// still works and the plugin still holds nothing. A test realm issues the
// sessions, the broker signs in through the login flow, the proxy fetches
// and attaches the sessions, the demo API accepts only its own realm, and
// the plugin finds the same seeded flaws.
func TestBrokeredSessionsEndToEnd(t *testing.T) {
	const redirect = "http://orders.example.test/callback"
	passwords := map[string]string{"alice": "pw-alice-0001", "bob": "pw-bob-0001", "admin": "pw-admin-0001"}
	idp := oidctest.New("seamline-demo", "orders-web", redirect, map[string]oidctest.User{
		"alice": {Password: passwords["alice"], Roles: []string{"customer"}},
		"bob":   {Password: passwords["bob"], Roles: []string{"customer"}},
		"admin": {Password: passwords["admin"], Roles: []string{"admin"}},
	})
	t.Cleanup(idp.Close)

	app := httptest.NewServer(demoapi.NewWithIssuer(idp.Issuer(), "orders-web").Handler())
	t.Cleanup(app.Close)
	appURL, _ := url.Parse(app.URL)

	const brokerToken = "proxy-to-broker-token-01"
	secrets := map[string]string{"CALLER": brokerToken, "PW_ALICE": passwords["alice"], "PW_BOB": passwords["bob"], "PW_ADMIN": passwords["admin"]}
	lookup := func(k string) (string, bool) { v, ok := secrets[k]; return v, ok }
	b, err := broker.New(broker.Config{
		CallerTokenEnv: "CALLER", AllowedIssuers: []string{idp.Issuer()},
		Apps: map[string]broker.App{"orders-api": {
			Issuer: idp.Issuer(), ClientID: "orders-web", RedirectURI: redirect,
			Personas: map[string]broker.Identity{
				"customer_basic": {Username: "alice", PasswordEnv: "PW_ALICE"},
				"customer_other": {Username: "bob", PasswordEnv: "PW_BOB"},
				"admin":          {Username: "admin", PasswordEnv: "PW_ADMIN"},
			},
		}},
	}, nil, broker.Options{LookupEnv: lookup})
	if err != nil {
		t.Fatal(err)
	}
	brokerSrv := httptest.NewServer(b)
	t.Cleanup(brokerSrv.Close)

	sum := sha256.Sum256([]byte(jobToken))
	brokered := proxy.Persona{Header: "Authorization", Prefix: "Bearer ", Broker: true}
	p, err := proxy.NewWithOptions(proxy.Config{
		Broker:         &proxy.BrokerConfig{URL: brokerSrv.URL, TokenEnv: "CALLER"},
		AllowedIssuers: []string{idp.Issuer()},
		Jobs: []proxy.Policy{{
			JobID: jobID, MaxRequests: 1000000, TokenSHA256: hex.EncodeToString(sum[:]), AllowedHosts: []string{appURL.Host},
			AllowLoopback: true, App: "orders-api", Env: "qa",
			Personas: map[string]proxy.Persona{"customer_basic": brokered, "customer_other": brokered, "admin": brokered},
		}},
	}, nil, proxy.Options{LookupEnv: lookup})
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(p)
	t.Cleanup(px.Close)
	pxURL, _ := url.Parse(px.URL)
	pxURL.User = url.UserPassword(jobID, jobToken)

	work := t.TempDir()
	docFile := filepath.Join(work, "openapi.json")
	if err := os.WriteFile(docFile, demoapi.OpenAPI(), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"spec_version": "1.0", "job_id": "01JDBROKER",
		"release":  map[string]any{"app": "orders-api", "version": "1.0.0", "commit": "abcdef1", "env": "qa"},
		"target":   map[string]any{"base_url": app.URL, "openapi": docFile},
		"personas": allPersonas, "profile": "release-fast",
		"budget": map[string]any{"max_requests": 500, "max_minutes": 1},
	})
	jobFile := filepath.Join(work, "job.json")
	if err := os.WriteFile(jobFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	k, err := pluginkit.New(personaswap.Info, pluginkit.Config{JobFile: jobFile, WorkDir: work, ProxyURL: pxURL.String()})
	if err != nil {
		t.Fatal(err)
	}
	summary, err := personaswap.Run(context.Background(), k)
	if err != nil {
		t.Fatalf("plugin failed: %v", err)
	}
	if err := k.Finish(summary); err != nil {
		t.Fatal(err)
	}

	if summary.Findings != 2 || summary.Partial {
		t.Fatalf("expected the two seeded authorization flaws, got %+v", summary)
	}
	for _, persona := range allPersonas {
		if summary.AuthenticatedPersona[persona] == 0 {
			t.Errorf("persona %s never got an authenticated response", persona)
		}
	}
	// One sign-in per persona, however many requests the plugin made.
	if idp.Logins() != 3 {
		t.Errorf("expected 3 sign-ins, got %d", idp.Logins())
	}

	// Nothing the plugin wrote contains a token or a password.
	_ = filepath.WalkDir(work, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, _ := os.ReadFile(path)
		for name, pw := range passwords {
			if strings.Contains(string(content), pw) {
				t.Errorf("%s contains the password for %s", path, name)
			}
		}
		// Every access token starts with the same encoded header.
		if strings.Contains(string(content), "eyJhbGciOiJSUzI1NiIs") || strings.Contains(string(content), brokerToken) {
			t.Errorf("%s contains a session or the broker token", path)
		}
		return nil
	})

	// A plugin that goes to the broker itself gets nothing: it has no caller
	// token, and its job token is not one.
	for _, token := range []string{"", jobToken} {
		req, _ := http.NewRequest(http.MethodPost, brokerSrv.URL+"/v1/sessions",
			strings.NewReader(`{"job_id":"x","app":"orders-api","env":"qa","persona":"admin"}`))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("broker answered an unauthorized caller with status %d", resp.StatusCode)
		}
	}
}
