// Package broker is the Seamline identity broker. It mints short-lived
// sessions for test identities by signing in through the identity provider's
// real login flow (authorization code with PKCE, through the login form), and
// hands them only to the scope proxy.
//
// Three rules are enforced here, in code, whatever the policy engine says:
//
//   - The broker signs in only against issuers on its non-production
//     allowlist.
//   - A token whose issuer is not the one it asked for is discarded.
//   - Sessions go to an authenticated caller (the scope proxy), never to a
//     plugin.
package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/juliedavila/seamline/internal/callerauth"
	"github.com/juliedavila/seamline/internal/configsrc"
	"github.com/juliedavila/seamline/internal/envname"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/juliedavila/seamline/internal/oidc"
)

// Identity is one test identity's sign-in details. The password is read
// from the environment, never from configuration.
type Identity struct {
	Username    string `json:"username"`
	PasswordEnv string `json:"password_env"`
}

// App is one application's identity setup.
type App struct {
	Issuer      string              `json:"issuer"`
	ClientID    string              `json:"client_id"`
	RedirectURI string              `json:"redirect_uri"`
	Personas    map[string]Identity `json:"personas"`
}

// NegativeTest names an endpoint that must REFUSE a test session, usually a
// production app or a stand-in for one.
type NegativeTest struct {
	App     string `json:"app"`
	Env     string `json:"env"`
	Persona string `json:"persona"`
	URL     string `json:"url"`
}

// Config is the broker's configuration file.
type Config struct {
	Listen string `json:"listen"`
	// The ways the scope proxy may prove it is the caller. It is admitted
	// by any one that is set, and at least one must be.
	//
	// CallerTokenEnv names the environment variable holding a shared token.
	CallerTokenEnv string `json:"caller_token_env,omitempty"`
	// CallerOIDC admits a workload token from a listed issuer.
	CallerOIDC []callerauth.OIDCCaller `json:"caller_oidc,omitempty"`
	// CallerAWS admits a caller that proves it runs as a listed AWS role.
	CallerAWS *callerauth.AWSCaller `json:"caller_aws,omitempty"`
	// CallerTLS admits a caller by its client certificate. It needs TLS.
	CallerTLS *callerauth.TLSCaller `json:"caller_tls,omitempty"`
	// TLS makes the broker serve HTTPS. Empty means plain HTTP.
	TLS *callerauth.ServerTLS `json:"tls,omitempty"`
	// AllowedIssuers is the non-production allowlist. The broker never signs
	// in anywhere else.
	AllowedIssuers []string `json:"allowed_issuers"`
	// OPAURL is the policy decision endpoint, for example
	// http://opa:8181/v1/data/seamline/broker/allow. Empty means the apps
	// table below is the only policy.
	OPAURL        string         `json:"opa_url,omitempty"`
	Apps          map[string]App `json:"apps"`
	NegativeTests []NegativeTest `json:"negative_tests,omitempty"`
}

// LoadConfig reads and validates a configuration file.
func LoadConfig(file string) (Config, error) {
	var c Config
	b, err := configsrc.Read(file)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("parse %s: %w", file, err)
	}
	return c, c.Validate()
}

// Callers gathers the ways a caller is admitted.
func (c Config) Callers() callerauth.Rules {
	return callerauth.Rules{TokenEnv: c.CallerTokenEnv, OIDC: c.CallerOIDC, AWS: c.CallerAWS, TLS: c.CallerTLS, Server: c.TLS}
}

// Validate reports the first problem in the configuration.
func (c Config) Validate() error {
	if err := c.Callers().Validate(); err != nil {
		return err
	}
	if len(c.AllowedIssuers) == 0 {
		return errors.New("config: allowed_issuers is required: the broker signs in only against a non-production allowlist")
	}
	if len(c.Apps) == 0 {
		return errors.New("config: at least one app is required")
	}
	allowed := map[string]bool{}
	for _, iss := range c.AllowedIssuers {
		allowed[iss] = true
	}
	for name, app := range c.Apps {
		if err := validateApp(name, app, allowed); err != nil {
			return err
		}
	}
	for _, nt := range c.NegativeTests {
		if _, ok := c.Apps[nt.App].Personas[nt.Persona]; !ok || nt.URL == "" || nt.Env == "" {
			return fmt.Errorf("config: negative test for %s/%s is incomplete", nt.App, nt.Persona)
		}
	}
	return nil
}

// validateApp reports the first problem in one app's configuration.
func validateApp(name string, app App, allowed map[string]bool) error {
	if !allowed[app.Issuer] {
		return fmt.Errorf("config: app %q uses issuer %q, which is not on the non-production allowlist", name, app.Issuer)
	}
	if app.ClientID == "" || app.RedirectURI == "" {
		return fmt.Errorf("config: app %q needs client_id and redirect_uri", name)
	}
	if len(app.Personas) == 0 {
		return fmt.Errorf("config: app %q has no personas", name)
	}
	for p, id := range app.Personas {
		if id.Username == "" || id.PasswordEnv == "" {
			return fmt.Errorf("config: app %q persona %q needs username and password_env", name, p)
		}
	}
	return nil
}

// Session is what the broker returns to the proxy.
type Session struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   int64  `json:"expires_at"` // Unix seconds
	Issuer      string `json:"issuer"`
}

// Options tune a Broker beyond its configuration.
type Options struct {
	LookupEnv func(string) (string, bool) // nil means os.LookupEnv
	HTTP      *http.Client                // base client; nil means a default
	// STSEndpoint stands in for AWS when checking a caller's role. For tests.
	STSEndpoint string
}

// Broker mints and caches sessions.
type Broker struct {
	cfg       Config
	log       *slog.Logger
	callers   *callerauth.Verifier
	passwords map[string]string // app/persona -> password
	allowed   map[string]bool
	http      *http.Client

	mu    sync.Mutex
	cache map[string]Session
	// signIn holds one lock per app and persona, so a slow identity
	// provider delays only that persona and not every other app's sign-in.
	signIn map[string]*sync.Mutex
}

// DeniedError is a refusal by rule or policy, as opposed to a failure.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return "denied: " + e.Reason }

// New builds a Broker. It fails if any secret it needs is missing.
func New(cfg Config, log *slog.Logger, opts Options) (*Broker, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	b := &Broker{cfg: cfg, log: log, passwords: map[string]string{}, allowed: map[string]bool{}, cache: map[string]Session{}}
	callers, err := callerauth.NewVerifier(cfg.Callers(), callerauth.ServerOptions{LookupEnv: lookup, HTTP: opts.HTTP, STSEndpoint: opts.STSEndpoint})
	if err != nil {
		return nil, err
	}
	b.callers = callers
	for _, iss := range cfg.AllowedIssuers {
		b.allowed[iss] = true
	}
	for name, app := range cfg.Apps {
		for p, id := range app.Personas {
			pw, ok := lookup(id.PasswordEnv)
			if !ok || pw == "" {
				return nil, fmt.Errorf("app %q persona %q: environment variable %s is not set", name, p, id.PasswordEnv)
			}
			b.passwords[name+"/"+p] = pw
		}
	}
	b.http = opts.HTTP
	if b.http == nil {
		b.http = &http.Client{Timeout: 15 * time.Second}
	}
	return b, nil
}

// Request asks for one persona's session on behalf of a job.
type Request struct {
	JobID   string `json:"job_id"`
	App     string `json:"app"`
	Env     string `json:"env"`
	Persona string `json:"persona"`
}

// SessionFor returns a session for the request, signing in if no cached
// session has at least a minute left.
func (b *Broker) SessionFor(ctx context.Context, req Request) (Session, error) {
	app, ok := b.cfg.Apps[req.App]
	if !ok {
		return Session{}, &DeniedError{"unknown app"}
	}
	id, ok := app.Personas[req.Persona]
	if !ok {
		return Session{}, &DeniedError{"persona is not defined for this app"}
	}
	// Hard rule, checked on every request and not only at startup.
	if !b.allowed[app.Issuer] {
		return Session{}, &DeniedError{"issuer is not on the non-production allowlist"}
	}
	if envname.Production(req.Env) {
		return Session{}, &DeniedError{"test identities are never used in production"}
	}
	if err := b.policyAllows(ctx, req, app.Issuer); err != nil {
		return Session{}, err
	}

	key := req.App + "/" + req.Persona
	cached := func() (Session, bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		s, ok := b.cache[key]
		return s, ok && time.Until(time.Unix(s.ExpiresAt, 0)) > time.Minute
	}
	if s, ok := cached(); ok {
		return s, nil
	}
	// One sign-in at a time for this persona; others are not held up.
	b.mu.Lock()
	if b.signIn == nil {
		b.signIn = map[string]*sync.Mutex{}
	}
	one := b.signIn[key]
	if one == nil {
		one = &sync.Mutex{}
		b.signIn[key] = one
	}
	b.mu.Unlock()
	one.Lock()
	defer one.Unlock()
	if s, ok := cached(); ok {
		return s, nil // signed in while this request waited
	}
	s, err := b.login(ctx, app, id.Username, b.passwords[key])
	if err != nil {
		b.log.Error("login", "app", req.App, "persona", req.Persona, "err", err.Error())
		return Session{}, err
	}
	b.mu.Lock()
	b.cache[key] = s
	b.mu.Unlock()
	b.log.Info("login", "app", req.App, "persona", req.Persona, "issuer", s.Issuer, "expires_at", s.ExpiresAt)
	return s, nil
}

// policyAllows asks the policy engine. With no engine configured, the apps
// table already answered the question.
func (b *Broker) policyAllows(ctx context.Context, req Request, issuer string) error {
	if b.cfg.OPAURL == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]any{"input": map[string]string{
		"app": req.App, "env": req.Env, "persona": req.Persona, "issuer": issuer, "job_id": req.JobID,
	}})
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.OPAURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := b.http.Do(hreq)
	if err != nil {
		// Fail closed: no decision means no session.
		return fmt.Errorf("policy engine unreachable: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		Result *bool `json:"result"`
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("policy engine returned status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("policy engine's answer is not JSON: %w", err)
	}
	if out.Result == nil || !*out.Result {
		return &DeniedError{"policy does not allow this persona for this app"}
	}
	return nil
}

var (
	formRE   = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	actionRE = regexp.MustCompile(`(?is)\baction\s*=\s*"([^"]*)"`)
)

// login signs a test identity in the way a browser would: it loads the
// identity provider's login page, submits the form, and exchanges the
// resulting authorization code, with PKCE. It does not use the password
// grant, which production users never touch.
func (b *Broker) login(ctx context.Context, app App, username, password string) (Session, error) {
	client := b.loginClient()
	disc, err := discoverEndpoints(ctx, client, app)
	if err != nil {
		return Session{}, err
	}

	state, verifier := randomString(), randomString()+randomString()
	action, err := loginFormAction(ctx, client, disc, app, state, verifier)
	if err != nil {
		return Session{}, err
	}
	code, err := submitLoginForm(ctx, client, action, app, username, password, state)
	if err != nil {
		return Session{}, err
	}
	return b.exchangeCode(ctx, client, disc, app, code, verifier)
}

// loginClient returns an HTTP client that keeps cookies and follows no
// redirect, as one sign-in needs.
func (b *Broker) loginClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Transport: b.http.Transport, Timeout: b.http.Timeout, Jar: jar,
		// Every redirect is inspected, so the code is read from the final
		// redirect without contacting the app's callback.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// discoverEndpoints reads the issuer's metadata and checks its endpoints
// are on the issuer's own origin.
func discoverEndpoints(ctx context.Context, client *http.Client, app App) (oidc.Discovery, error) {
	disc, err := oidc.Discover(ctx, client, app.Issuer)
	if err != nil {
		return oidc.Discovery{}, fmt.Errorf("discovery: %w", err)
	}
	// The endpoints must belong to the issuer that was asked for.
	for _, endpoint := range []string{disc.AuthorizationEndpoint, disc.TokenEndpoint} {
		if !sameOrigin(endpoint, app.Issuer) {
			return oidc.Discovery{}, fmt.Errorf("issuer metadata points at another origin: %s", endpoint)
		}
	}
	return disc, nil
}

// loginFormAction starts the authorization request and returns the address
// the login page's form posts to.
func loginFormAction(ctx context.Context, client *http.Client, disc oidc.Discovery, app App, state, verifier string) (string, error) {
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {app.ClientID}, "redirect_uri": {app.RedirectURI},
		"scope": {"openid"}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	page, err := get(ctx, client, disc.AuthorizationEndpoint+"?"+q.Encode())
	if err != nil {
		return "", fmt.Errorf("authorization request: %w", err)
	}
	if page.status != http.StatusOK {
		return "", fmt.Errorf("authorization request: expected the login page, got status %d", page.status)
	}
	action := formAction(page.body)
	if action == "" {
		return "", errors.New("login page has no form to submit")
	}
	if !sameOrigin(action, app.Issuer) {
		return "", fmt.Errorf("login form posts to another origin: %s", action)
	}
	return action, nil
}

// submitLoginForm posts the username and password and returns the
// authorization code from the redirect that follows.
func submitLoginForm(ctx context.Context, client *http.Client, action string, app App, username, password, state string) (string, error) {
	form := url.Values{"username": {username}, "password": {password}, "credentialId": {""}}
	freq, err := http.NewRequestWithContext(ctx, http.MethodPost, action, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	freq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fresp, err := client.Do(freq)
	if err != nil {
		return "", fmt.Errorf("submit login form: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(fresp.Body, 1<<20))
	fresp.Body.Close()
	location := fresp.Header.Get("Location")
	if fresp.StatusCode < 300 || fresp.StatusCode > 399 || !strings.HasPrefix(location, app.RedirectURI) {
		return "", fmt.Errorf("sign-in did not complete (status %d): wrong credentials, or the identity needs an extra step such as a password change", fresp.StatusCode)
	}
	back, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	if back.Query().Get("state") != state || back.Query().Get("code") == "" {
		return "", errors.New("sign-in redirect is missing the code or carries the wrong state")
	}
	return back.Query().Get("code"), nil
}

// exchangeCode trades the authorization code for an access token and
// checks the token came from the issuer that was asked for.
func (b *Broker) exchangeCode(ctx context.Context, client *http.Client, disc oidc.Discovery, app App, code, verifier string) (Session, error) {
	tform := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {app.RedirectURI}, "client_id": {app.ClientID}, "code_verifier": {verifier},
	}
	treq, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(tform.Encode()))
	if err != nil {
		return Session{}, err
	}
	treq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tresp, err := client.Do(treq)
	if err != nil {
		return Session{}, fmt.Errorf("token request: %w", err)
	}
	defer tresp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if tresp.StatusCode != http.StatusOK || json.NewDecoder(tresp.Body).Decode(&tok) != nil || tok.AccessToken == "" {
		return Session{}, fmt.Errorf("token request failed with status %d", tresp.StatusCode)
	}
	claims, err := oidc.Unverified(tok.AccessToken)
	if err != nil {
		return Session{}, fmt.Errorf("access token: %w", err)
	}
	if claims.Issuer != app.Issuer || !b.allowed[claims.Issuer] {
		return Session{}, fmt.Errorf("token came from issuer %q, not the one requested", claims.Issuer)
	}
	return Session{AccessToken: tok.AccessToken, ExpiresAt: claims.Expires, Issuer: claims.Issuer}, nil
}

type page struct {
	status int
	body   string
}

func get(ctx context.Context, c *http.Client, target string) (page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return page{}, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return page{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return page{resp.StatusCode, string(b)}, err
}

// formAction finds the login form's action. Keycloak's form has the id
// kc-form-login; any other page falls back to its first form.
func formAction(body string) string {
	forms := formRE.FindAllString(body, -1)
	pick := ""
	for _, f := range forms {
		if strings.Contains(f, "kc-form-login") {
			pick = f
			break
		}
	}
	if pick == "" && len(forms) > 0 {
		pick = forms[0]
	}
	if m := actionRE.FindStringSubmatch(pick); m != nil {
		return html.UnescapeString(m[1])
	}
	return ""
}

func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Scheme == ub.Scheme && ua.Host == ub.Host
}

func randomString() string {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

// ServeHTTP serves the broker's API to the scope proxy.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions":
		b.handleSession(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (b *Broker) handleSession(w http.ResponseWriter, r *http.Request) {
	caller, err := b.callers.Verify(r)
	if err != nil {
		// Why is for this log only: the caller learns nothing about the rules.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "caller is not authorized"})
		b.log.Warn("session", "decision", "deny", "reason", "unauthenticated caller", "detail", err.Error())
		return
	}
	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request must be JSON"})
		return
	}
	s, err := b.SessionFor(r.Context(), req)
	var denied *DeniedError
	switch {
	case errors.As(err, &denied):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": denied.Reason})
		b.log.Warn("session", "decision", "deny", "caller", caller, "app", req.App, "persona", req.Persona, "reason", denied.Reason)
	case err != nil:
		// The cause is logged, not returned: it may describe the identity.
		b.log.Error("session", "decision", "error", "caller", caller, "app", req.App, "persona", req.Persona, "err", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "sign-in failed"})
	default:
		b.log.Info("session", "decision", "allow", "caller", caller, "app", req.App, "persona", req.Persona)
		writeJSON(w, http.StatusOK, s)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// NegativeResult is the outcome of presenting a test session where it must
// be refused.
type NegativeResult struct {
	App     string `json:"app"`
	Persona string `json:"persona"`
	URL     string `json:"url"`
	Status  int    `json:"status"`
	Refused bool   `json:"refused"`
	Error   string `json:"error,omitempty"`
}

// RunNegativeTests signs each configured identity in and presents its
// session to an endpoint that must refuse it. It returns an error if any
// endpoint accepted a test session, or if a check could not be made:
// "could not check" is not "refused".
func (b *Broker) RunNegativeTests(ctx context.Context) ([]NegativeResult, error) {
	var results []NegativeResult
	failed := 0
	for _, nt := range b.cfg.NegativeTests {
		res := b.runNegativeTest(ctx, nt)
		if !res.Refused {
			failed++
		}
		results = append(results, res)
	}
	if len(results) == 0 {
		return results, errors.New("no negative tests are configured")
	}
	if failed > 0 {
		return results, fmt.Errorf("%d of %d negative tests did not end in a refusal", failed, len(results))
	}
	return results, nil
}

// runNegativeTest signs one identity in, presents its session to the
// endpoint, and records whether the endpoint refused it.
func (b *Broker) runNegativeTest(ctx context.Context, nt NegativeTest) NegativeResult {
	res := NegativeResult{App: nt.App, Persona: nt.Persona, URL: nt.URL}
	s, err := b.SessionFor(ctx, Request{JobID: "negative-test", App: nt.App, Env: nt.Env, Persona: nt.Persona})
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, nt.URL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Authorization", "Bearer "+s.AccessToken)
	resp, err := b.http.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	resp.Body.Close()
	res.Status = resp.StatusCode
	res.Refused = resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
	return res
}
