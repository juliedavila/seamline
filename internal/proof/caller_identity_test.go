package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/broker"
	"github.com/juliedavila/seamline/internal/callerauth"
	"github.com/juliedavila/seamline/internal/callerauth/callerauthtest"
	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/oidc/oidctest"
	"github.com/juliedavila/seamline/internal/proxy"
	"github.com/juliedavila/seamline/internal/sigv4"
)

// Claim: with each of the four ways the proxy can prove itself to the
// broker, a plugin's request reaches the app signed in as its persona, and
// with the wrong identity in each way no session is handed out. The real
// proxy and the real broker are used, over real connections.
func TestEveryWayTheProxyProvesItselfToTheBroker(t *testing.T) {
	const redirect = "http://orders.example.test/callback"
	idp := oidctest.New("seamline-demo", "orders-web", redirect, map[string]oidctest.User{"alice": {Password: "pw-alice-0001", Roles: []string{"customer"}}})
	t.Cleanup(idp.Close)
	app := httptest.NewServer(demoapi.NewWithIssuer(idp.Issuer(), "orders-web").Handler())
	t.Cleanup(app.Close)
	appURL, _ := url.Parse(app.URL)

	// The platform that issues workload tokens, AWS, and a certificate authority.
	platform := oidctest.New("cluster", "unused", "http://unused.example.test/cb", nil)
	t.Cleanup(platform.Close)
	const (
		proxySub = "system:serviceaccount:seamline:proxy"
		aud      = "seamline-broker.example.test"
		region   = "eu-west-1"
		proxyID  = "spiffe://example.test/seamline/proxy"
	)
	keys := sigv4.Credentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret-example"}
	sts := callerauthtest.STS(t, keys, region, "arn:aws:sts::123456789012:assumed-role/seamline-proxy/task-1")
	pki := callerauthtest.NewPKI(t)
	serverCert, serverKey := pki.Issue(t, "127.0.0.1")
	proxyCert, proxyKey := pki.Issue(t, proxyID)
	otherCert, otherKey := pki.Issue(t, "spiffe://example.test/another/workload")
	tokenFile := func(sub string) string {
		file := filepath.Join(t.TempDir(), "token")
		if err := os.WriteFile(file, []byte(platform.MintClaims(map[string]any{"sub": sub, "aud": aud}, time.Minute)), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	awsKeys := func(secret string) *sigv4.Provider {
		vars := map[string]string{"AWS_ACCESS_KEY_ID": keys.AccessKeyID, "AWS_SECRET_ACCESS_KEY": secret}
		return &sigv4.Provider{LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }}
	}
	secrets := map[string]string{"CALLER": "proxy-to-broker-token-01", "WRONG": "some-other-token-0000001", "PW_ALICE": "pw-alice-0001"}
	lookup := func(k string) (string, bool) { v, ok := secrets[k]; return v, ok }

	type way struct {
		name   string
		broker func(*broker.Config)
		good   proxy.BrokerConfig
		bad    proxy.BrokerConfig
		// goodAWS and badAWS are the AWS keys the proxy signs with.
		goodAWS, badAWS *sigv4.Provider
	}
	serverTLS := &callerauth.ServerTLS{CertFile: serverCert, KeyFile: serverKey, ClientCAFile: pki.CAFile}
	for _, w := range []way{
		{name: "a shared token",
			broker: func(c *broker.Config) { c.CallerTokenEnv = "CALLER" },
			good:   proxy.BrokerConfig{TokenEnv: "CALLER"}, bad: proxy.BrokerConfig{TokenEnv: "WRONG"}},
		{name: "an OIDC workload token",
			broker: func(c *broker.Config) {
				c.CallerOIDC = []callerauth.OIDCCaller{{Issuer: platform.Issuer(), Audience: aud, Match: map[string][]string{"sub": {proxySub}}}}
			},
			good: proxy.BrokerConfig{TokenFile: tokenFile(proxySub)}, bad: proxy.BrokerConfig{TokenFile: tokenFile("system:serviceaccount:default:other")}},
		{name: "an AWS role",
			broker: func(c *broker.Config) {
				c.CallerAWS = &callerauth.AWSCaller{Region: region, Audience: aud, Roles: []string{"arn:aws:iam::123456789012:role/seamline-proxy"}}
			},
			good: proxy.BrokerConfig{AWS: &callerauth.AWSClient{Region: region, Audience: aud}}, goodAWS: awsKeys(keys.SecretAccessKey),
			bad: proxy.BrokerConfig{AWS: &callerauth.AWSClient{Region: region, Audience: aud}}, badAWS: awsKeys("not-the-secret")},
		{name: "a client certificate",
			broker: func(c *broker.Config) {
				c.TLS, c.CallerTLS = serverTLS, &callerauth.TLSCaller{Names: []string{proxyID}}
			},
			good: proxy.BrokerConfig{TLS: &callerauth.ClientTLS{CAFile: pki.CAFile, CertFile: proxyCert, KeyFile: proxyKey}},
			bad:  proxy.BrokerConfig{TLS: &callerauth.ClientTLS{CAFile: pki.CAFile, CertFile: otherCert, KeyFile: otherKey}}},
	} {
		t.Run(w.name, func(t *testing.T) {
			cfg := broker.Config{AllowedIssuers: []string{idp.Issuer()}, Apps: map[string]broker.App{"orders-api": {
				Issuer: idp.Issuer(), ClientID: "orders-web", RedirectURI: redirect,
				Personas: map[string]broker.Identity{"customer_basic": {Username: "alice", PasswordEnv: "PW_ALICE"}},
			}}}
			w.broker(&cfg)
			b, err := broker.New(cfg, nil, broker.Options{LookupEnv: lookup, STSEndpoint: sts.URL})
			if err != nil {
				t.Fatal(err)
			}
			brokerSrv := httptest.NewUnstartedServer(b)
			if tlsConfig, err := cfg.Callers().TLSConfig(); err != nil {
				t.Fatal(err)
			} else if tlsConfig != nil {
				brokerSrv.TLS = tlsConfig
				brokerSrv.StartTLS()
			} else {
				brokerSrv.Start()
			}
			t.Cleanup(brokerSrv.Close)

			whoami := func(bc proxy.BrokerConfig, aws *sigv4.Provider) (int, string, string) {
				t.Helper()
				bc.URL = brokerSrv.URL
				sum := sha256.Sum256([]byte(jobToken))
				p, err := proxy.NewWithOptions(proxy.Config{
					Broker: &bc, AllowedIssuers: []string{idp.Issuer()},
					Jobs: []proxy.Policy{{
						JobID: jobID, MaxRequests: 100, TokenSHA256: hex.EncodeToString(sum[:]), AllowedHosts: []string{appURL.Host},
						AllowLoopback: true, App: "orders-api", Env: "qa",
						Personas: map[string]proxy.Persona{"customer_basic": {Header: "Authorization", Prefix: "Bearer ", Broker: true}},
					}},
				}, nil, proxy.Options{LookupEnv: lookup, BrokerAWS: aws})
				if err != nil {
					t.Fatal(err)
				}
				px := httptest.NewServer(p)
				defer px.Close()
				pxURL, _ := url.Parse(px.URL)
				pxURL.User = url.UserPassword(jobID, jobToken)
				client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pxURL)}}
				req, _ := http.NewRequest(http.MethodGet, app.URL+"/whoami", nil)
				req.Header.Set("X-Seamline-Persona", "customer_basic")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(body), resp.Header.Get("X-Seamline-Block-Reason")
			}
			if status, body, _ := whoami(w.good, w.goodAWS); status != http.StatusOK || !strings.Contains(body, `"alice"`) {
				t.Errorf("the proxy's own identity: status %d, body %s", status, body)
			}
			if status, body, reason := whoami(w.bad, w.badAWS); status == http.StatusOK || reason != proxy.ReasonSessionUnavailable {
				t.Errorf("another identity: status %d, reason %q, body %s", status, reason, body)
			}
		})
	}
}
