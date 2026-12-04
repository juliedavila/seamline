package callerauth_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/callerauth"
	"github.com/juliedavila/seamline/internal/callerauth/callerauthtest"
	"github.com/juliedavila/seamline/internal/oidc/oidctest"
	"github.com/juliedavila/seamline/internal/sigv4"
)

const (
	region   = "eu-west-1"
	audience = "seamline-broker.example.test"
	proxyARN = "arn:aws:sts::123456789012:assumed-role/seamline-proxy/task-0001"
	roleARN  = "arn:aws:iam::123456789012:role/seamline-proxy"
)

var keys = sigv4.Credentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret-example", SessionToken: "session-example"}

func env(vars map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
}

// ask presents a credential to a verifier the way the proxy calls the
// broker, and returns who the verifier says it is.
func ask(t *testing.T, cred *callerauth.Credential, v *callerauth.Verifier) (string, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://broker.example.test/v1/sessions", nil)
	if err := cred.Apply(context.Background(), req); err != nil {
		t.Fatalf("apply: %v", err)
	}
	return v.Verify(req)
}

func credential(t *testing.T, c callerauth.Client, vars map[string]string) *callerauth.Credential {
	t.Helper()
	cred, err := callerauth.NewCredential(c, callerauth.ClientOptions{LookupEnv: env(vars), AWS: &sigv4.Provider{LookupEnv: env(vars)}})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

var awsEnv = map[string]string{"AWS_ACCESS_KEY_ID": keys.AccessKeyID, "AWS_SECRET_ACCESS_KEY": keys.SecretAccessKey, "AWS_SESSION_TOKEN": keys.SessionToken}

// Claim: a shared token still works, and nothing else gets in on it.
func TestASharedTokenAdmitsItsHolder(t *testing.T) {
	v, err := callerauth.NewVerifier(callerauth.Rules{TokenEnv: "CALLER"}, callerauth.ServerOptions{LookupEnv: env(map[string]string{"CALLER": "proxy-caller-token-0001"})})
	if err != nil {
		t.Fatal(err)
	}
	if who, err := ask(t, credential(t, callerauth.Client{TokenEnv: "T"}, map[string]string{"T": "proxy-caller-token-0001\n"}), v); err != nil || who != "token" {
		t.Errorf("the right token: %q, %v", who, err)
	}
	if _, err := ask(t, credential(t, callerauth.Client{TokenEnv: "T"}, map[string]string{"T": "another-token-000001"}), v); err == nil {
		t.Error("a wrong token was admitted")
	}
	if _, err := v.Verify(httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)); err == nil {
		t.Error("a caller with no identity was admitted")
	}
}

// Claim: an OIDC workload token admits the workload the rule names, and
// only it: not another workload of the same issuer, not a token for another
// audience, not a token from another issuer.
func TestAWorkloadTokenAdmitsOnlyTheNamedWorkload(t *testing.T) {
	issuer := oidctest.New("cluster", "unused", "http://unused.example.test/cb", nil)
	t.Cleanup(issuer.Close)
	other := oidctest.New("other", "unused", "http://unused.example.test/cb", nil)
	t.Cleanup(other.Close)
	const proxySub = "system:serviceaccount:seamline:proxy"
	v, err := callerauth.NewVerifier(callerauth.Rules{OIDC: []callerauth.OIDCCaller{{
		Issuer: issuer.Issuer(), Audience: audience, Match: map[string][]string{"sub": {proxySub}},
	}}}, callerauth.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "token")
	present := func(token string) (string, error) {
		t.Helper()
		if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return ask(t, credential(t, callerauth.Client{TokenFile: file}, nil), v)
	}
	if who, err := present(issuer.MintClaims(map[string]any{"sub": proxySub, "aud": audience}, time.Minute)); err != nil || who != "oidc:"+proxySub {
		t.Errorf("the proxy's token: %q, %v", who, err)
	}
	for name, token := range map[string]string{
		"another workload": issuer.MintClaims(map[string]any{"sub": "system:serviceaccount:default:other", "aud": audience}, time.Minute),
		"another audience": issuer.MintClaims(map[string]any{"sub": proxySub, "aud": "some-other-service"}, time.Minute),
		"another issuer":   other.MintClaims(map[string]any{"sub": proxySub, "aud": audience}, time.Minute),
		"an expired token": issuer.MintClaims(map[string]any{"sub": proxySub, "aud": audience}, -time.Minute),
	} {
		if who, err := present(token); err == nil {
			t.Errorf("%s was admitted as %q", name, who)
		}
	}

	// The file is read at every call: a rotated token is used at once.
	cred := credential(t, callerauth.Client{TokenFile: file}, nil)
	_ = os.WriteFile(file, []byte(issuer.MintClaims(map[string]any{"sub": proxySub, "aud": audience}, time.Minute)), 0o600)
	if _, err := ask(t, cred, v); err != nil {
		t.Errorf("after the token was replaced: %v", err)
	}
}

func awsVerifier(t *testing.T, sts string, roles ...string) *callerauth.Verifier {
	t.Helper()
	v, err := callerauth.NewVerifier(callerauth.Rules{AWS: &callerauth.AWSCaller{Region: region, Audience: audience, Roles: roles}},
		callerauth.ServerOptions{STSEndpoint: sts})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Claim: an AWS role admits a caller that runs as it, with no shared
// secret, and a request signed for another broker, by another role, or
// aimed anywhere but AWS is refused.
func TestAnAWSRoleAdmitsOnlyThatRole(t *testing.T) {
	sts := callerauthtest.STS(t, keys, region, proxyARN)
	good := credential(t, callerauth.Client{AWS: &callerauth.AWSClient{Region: region, Audience: audience}}, awsEnv)

	if who, err := ask(t, good, awsVerifier(t, sts.URL, roleARN)); err != nil || who != "aws:"+roleARN {
		t.Errorf("the proxy's role: %q, %v", who, err)
	}
	// A role listed with its path is the same role.
	if _, err := ask(t, good, awsVerifier(t, sts.URL, "arn:aws:iam::123456789012:role/platform/seamline-proxy")); err != nil {
		t.Errorf("a role listed with a path: %v", err)
	}
	if who, err := ask(t, good, awsVerifier(t, sts.URL, "arn:aws:iam::123456789012:role/something-else")); err == nil {
		t.Errorf("a role that is not listed was admitted as %q", who)
	}
	// Signed for another broker: AWS refuses it when this broker sends its
	// own audience.
	elsewhere := credential(t, callerauth.Client{AWS: &callerauth.AWSClient{Region: region, Audience: "another-broker.example.test"}}, awsEnv)
	if who, err := ask(t, elsewhere, awsVerifier(t, sts.URL, roleARN)); err == nil {
		t.Errorf("a request signed for another broker was admitted as %q", who)
	}
	// Signed with other keys.
	forged := map[string]string{"AWS_ACCESS_KEY_ID": keys.AccessKeyID, "AWS_SECRET_ACCESS_KEY": "not-the-secret"}
	if who, err := ask(t, credential(t, callerauth.Client{AWS: &callerauth.AWSClient{Region: region, Audience: audience}}, forged), awsVerifier(t, sts.URL, roleARN)); err == nil {
		t.Errorf("a request signed with other keys was admitted as %q", who)
	}
}

// Claim: when AWS cannot be reached, the reason given for the log does not
// carry the signed request, which is a credential until it expires.
func TestAFailedCallToAWSDoesNotPutTheSignedRequestInTheLog(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	good := credential(t, callerauth.Client{AWS: &callerauth.AWSClient{Region: region, Audience: audience}}, awsEnv)
	_, err := ask(t, good, awsVerifier(t, gone.URL, roleARN))
	if err == nil {
		t.Fatal("a caller was admitted with AWS unreachable")
	}
	for _, secret := range []string{"X-Amz-Signature", "X-Amz-Security-Token", keys.SessionToken, "X-Amz-Credential"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the reason carries %s: %v", secret, err)
		}
	}
}

// Claim: the broker sends a caller's signed request only to AWS. A caller
// cannot make it call another address, or accept a request that signs no
// audience.
func TestTheBrokerSendsASignedRequestOnlyToAWS(t *testing.T) {
	called := false
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		_, _ = w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>` + proxyARN + `</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`))
	}))
	t.Cleanup(trap.Close)
	v := awsVerifier(t, trap.URL, roleARN)
	signed, err := sigv4.PresignCallerIdentity(keys, region, audience, time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for name, u := range map[string]string{
		"another host":         strings.Replace(signed, "sts.eu-west-1.amazonaws.com", "attacker.example.test", 1),
		"another region":       strings.Replace(signed, "sts.eu-west-1.amazonaws.com", "sts.us-east-1.amazonaws.com", 1),
		"plain http":           strings.Replace(signed, "https://", "http://", 1),
		"a userinfo host":      strings.Replace(signed, "https://", "https://sts.eu-west-1.amazonaws.com@", 1),
		"another action":       strings.Replace(signed, "GetCallerIdentity", "GetSessionToken", 1),
		"no audience signed":   strings.Replace(signed, "host%3Bx-seamline-audience", "host", 1),
		"not a URL":            "::",
		"an empty request":     "",
		"a path on the host":   strings.Replace(signed, "amazonaws.com/?", "amazonaws.com/elsewhere?", 1),
		"a host with a suffix": strings.Replace(signed, "amazonaws.com/", "amazonaws.com.attacker.example.test/", 1),
	} {
		called = false
		req := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
		req.Header.Set("Authorization", callerauth.AWSScheme+" "+base64.RawURLEncoding.EncodeToString([]byte(u)))
		if who, err := v.Verify(req); err == nil {
			t.Errorf("%s was admitted as %q", name, who)
		}
		if called {
			t.Errorf("%s: the broker made a call", name)
		}
	}
	// The unchanged request does go out, to the configured address only.
	req := httptest.NewRequest(http.MethodPost, "/v1/sessions", nil)
	req.Header.Set("Authorization", callerauth.AWSScheme+" "+base64.RawURLEncoding.EncodeToString([]byte(signed)))
	if _, err := v.Verify(req); err != nil || !called {
		t.Errorf("the unchanged request: called %v, %v", called, err)
	}
}

// Claim: a client certificate admits the caller it names, over a real TLS
// connection, and a certificate from the same authority with another name,
// or no certificate, does not.
func TestAClientCertificateAdmitsOnlyTheNamedCaller(t *testing.T) {
	pki := callerauthtest.NewPKI(t)
	serverCert, serverKey := pki.Issue(t, "127.0.0.1")
	const proxyID = "spiffe://example.test/seamline/proxy"
	rules := callerauth.Rules{
		TLS:    &callerauth.TLSCaller{Names: []string{proxyID}},
		Server: &callerauth.ServerTLS{CertFile: serverCert, KeyFile: serverKey, ClientCAFile: pki.CAFile},
	}
	v, err := callerauth.NewVerifier(rules, callerauth.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := rules.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Errorf("with a certificate as the only way in, one must be demanded: %v", tlsConfig.ClientAuth)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := v.Verify(r)
		if err != nil {
			http.Error(w, "refused", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(who))
	}))
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)

	call := func(c callerauth.Client) (int, string, error) {
		cred, err := callerauth.NewCredential(c, callerauth.ClientOptions{})
		if err != nil {
			t.Fatal(err)
		}
		conf, err := cred.TLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: conf}}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sessions", nil)
		if err := cred.Apply(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		buf := make([]byte, 200)
		n, _ := resp.Body.Read(buf)
		return resp.StatusCode, string(buf[:n]), nil
	}
	cert, key := pki.Issue(t, proxyID)
	if status, who, err := call(callerauth.Client{TLS: &callerauth.ClientTLS{CAFile: pki.CAFile, CertFile: cert, KeyFile: key}}); err != nil || status != 200 || who != "tls:"+proxyID {
		t.Errorf("the proxy's certificate: %d %q %v", status, who, err)
	}
	otherCert, otherKey := pki.Issue(t, "spiffe://example.test/some/other-workload")
	if status, who, err := call(callerauth.Client{TLS: &callerauth.ClientTLS{CAFile: pki.CAFile, CertFile: otherCert, KeyFile: otherKey}}); err == nil && status == 200 {
		t.Errorf("another workload's certificate was admitted as %q", who)
	}
	// A certificate from an authority the broker does not trust.
	rogue := callerauthtest.NewPKI(t)
	rogueCert, rogueKey := rogue.Issue(t, proxyID)
	if status, who, err := call(callerauth.Client{TLS: &callerauth.ClientTLS{CAFile: pki.CAFile, CertFile: rogueCert, KeyFile: rogueKey}}); err == nil && status == 200 {
		t.Errorf("a certificate from another authority was admitted as %q", who)
	}
	// No certificate at all, with a token the broker has no rule for.
	if status, _, err := call(callerauth.Client{TokenEnv: "PATH", TLS: &callerauth.ClientTLS{CAFile: pki.CAFile}}); err == nil && status == 200 {
		t.Error("a caller with no certificate was admitted")
	}
}

// Claim: settings that would admit too much, or cannot work, are refused
// at startup.
func TestSettingsThatCannotBeRightAreRefused(t *testing.T) {
	for name, r := range map[string]callerauth.Rules{
		"no way in":                            {},
		"a workload token with no match":       {OIDC: []callerauth.OIDCCaller{{Issuer: "https://issuer.example.test", Audience: audience}}},
		"a workload token with no audience":    {OIDC: []callerauth.OIDCCaller{{Issuer: "https://issuer.example.test", Match: map[string][]string{"sub": {"x"}}}}},
		"an AWS rule with no roles":            {AWS: &callerauth.AWSCaller{Region: region, Audience: audience}},
		"an AWS rule naming a user":            {AWS: &callerauth.AWSCaller{Region: region, Audience: audience, Roles: []string{"arn:aws:iam::123456789012:user/someone"}}},
		"a certificate rule with no authority": {TLS: &callerauth.TLSCaller{Names: []string{"proxy"}}},
		"a certificate rule with no names":     {TLS: &callerauth.TLSCaller{}, Server: &callerauth.ServerTLS{CertFile: "c", KeyFile: "k", ClientCAFile: "ca"}},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for name, c := range map[string]callerauth.Client{
		"nothing to present":           {},
		"two kinds of token":           {TokenEnv: "A", TokenFile: "/run/token"},
		"an AWS rule with no audience": {AWS: &callerauth.AWSClient{Region: region}},
		"a certificate with no key":    {TLS: &callerauth.ClientTLS{CertFile: "c"}},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// Claim: against the real AWS, a caller is admitted as the role it runs as
// and under no other audience. Opt-in: needs AWS credentials in the
// environment, SEAMLINE_LIVE_AWS_REGION and SEAMLINE_LIVE_AWS_ROLE (the IAM
// role ARN those credentials belong to).
func TestAnAWSRoleAgainstAWS(t *testing.T) {
	liveRegion, liveRole := os.Getenv("SEAMLINE_LIVE_AWS_REGION"), os.Getenv("SEAMLINE_LIVE_AWS_ROLE")
	if os.Getenv("SEAMLINE_LIVE_AWS") == "" || liveRegion == "" || liveRole == "" {
		t.Skip("set SEAMLINE_LIVE_AWS=1, SEAMLINE_LIVE_AWS_REGION and SEAMLINE_LIVE_AWS_ROLE, with AWS credentials in the environment, to run against AWS")
	}
	verifier := func(aud string, roles ...string) *callerauth.Verifier {
		v, err := callerauth.NewVerifier(callerauth.Rules{AWS: &callerauth.AWSCaller{Region: liveRegion, Audience: aud, Roles: roles}}, callerauth.ServerOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cred, err := callerauth.NewCredential(callerauth.Client{AWS: &callerauth.AWSClient{Region: liveRegion, Audience: audience}}, callerauth.ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	who, err := ask(t, cred, verifier(audience, liveRole))
	if err != nil || !strings.HasPrefix(who, "aws:arn:") {
		t.Fatalf("AWS did not vouch for the caller: %q, %v", who, err)
	}
	if who, err := ask(t, cred, verifier("another-broker.example.test", liveRole)); err == nil {
		t.Errorf("AWS accepted a request under another audience: %q", who)
	}
	if who, err := ask(t, cred, verifier(audience, "arn:aws:iam::123456789012:role/not-this-one")); err == nil {
		t.Errorf("a role that is not listed was admitted as %q", who)
	}
}
