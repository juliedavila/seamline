package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juliedavila/seamline/internal/oidc"
	"github.com/juliedavila/seamline/internal/redact"
	"github.com/juliedavila/seamline/internal/ticket"
)

// blockError marks a connection the proxy refused to make.
type blockError struct{ reason string }

func (e *blockError) Error() string { return "blocked: " + e.reason }

// Options tunes a Proxy beyond its configuration file.
type Options struct {
	// UpstreamRoots are the certificate authorities trusted when connecting
	// to targets. Nil means the system roots.
	UpstreamRoots *x509.CertPool
	// LookupEnv resolves session values. Nil means os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// TicketKeys are ticket verification keys, added to any the
	// configuration names by file.
	TicketKeys []ed25519.PublicKey
}

// session is one persona's credential, held only inside the proxy.
type session struct {
	header string
	value  string          // static sessions only
	prefix string          // brokered sessions: put before the token
	broker bool            // fetched from the identity broker at run time
	hosts  map[string]bool // empty means every host in scope
}

// brokered is a session fetched from the identity broker.
type brokered struct {
	token   string
	expires time.Time
}

// PersonaStats counts how a persona's requests were answered. A scan whose
// personas show no authenticated responses never got past the login.
type PersonaStats struct {
	Authenticated int64 `json:"authenticated"` // 2xx and 3xx
	Rejected      int64 `json:"rejected"`      // 401 and 403
	Other         int64 `json:"other"`
}

// Stats is a job's running totals.
type Stats struct {
	JobID    string                  `json:"job_id"`
	Requests int64                   `json:"requests"`
	Personas map[string]PersonaStats `json:"personas"`
	// ServiceRequests counts calls to services, such as a model API.
	ServiceRequests int64 `json:"service_requests,omitempty"`
	// ServiceRedactions counts the secrets and personal data the proxy
	// itself removed from service requests. A plugin that redacts properly
	// leaves this at zero; anything else means the plugin let data through.
	ServiceRedactions int64 `json:"service_redactions,omitempty"`
}

// service is a configured service as one job may use it.
type service struct {
	name     string
	header   string
	value    string
	methods  map[string]bool
	prefixes []string
	loopback bool
	redact   bool
}

type job struct {
	policy         Policy
	hosts          map[string]bool
	methods        map[string]bool
	sessions       map[string]session
	sessionHeaders map[string]bool
	used           atomic.Int64
	services       map[string]*service // by host:port
	serviceUsed    atomic.Int64
	redactions     atomic.Int64
	transport      *http.Transport

	mu    sync.Mutex
	stats map[string]*PersonaStats

	brokerMu sync.Mutex
	brokered map[string]brokered

	// expires is set for jobs that came from a ticket.
	expires time.Time
}

// Proxy is an HTTP forward proxy that enforces one Policy per job.
type Proxy struct {
	jobsMu   sync.RWMutex
	jobs     map[string]*job // keyed by token SHA-256
	log      *slog.Logger
	resolver *net.Resolver
	ca       *CA

	brokerURL   string
	brokerToken string
	brokerHTTP  *http.Client
	issuers     map[string]bool

	roots      *x509.CertPool
	lookup     func(string) (string, bool)
	tickets    *TicketConfig
	ticketKeys []ed25519.PublicKey
	scopes     map[string]TicketScope // by app/env
	services   map[string]Service
}

// New builds a Proxy from a validated configuration.
func New(cfg Config, log *slog.Logger) (*Proxy, error) {
	return NewWithOptions(cfg, log, Options{})
}

// NewWithOptions builds a Proxy with explicit options.
func NewWithOptions(cfg Config, log *slog.Logger, opts Options) (*Proxy, error) {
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
	p := &Proxy{jobs: map[string]*job{}, log: log, resolver: net.DefaultResolver, issuers: map[string]bool{}}
	for _, iss := range cfg.AllowedIssuers {
		p.issuers[iss] = true
	}
	if cfg.Broker != nil {
		token, ok := lookup(cfg.Broker.TokenEnv)
		if !ok || token == "" {
			return nil, fmt.Errorf("broker: environment variable %s is not set", cfg.Broker.TokenEnv)
		}
		p.brokerURL, p.brokerToken = strings.TrimRight(cfg.Broker.URL, "/"), token
		// The broker is control plane: reached directly, never through
		// another proxy, and never with a job's dialer.
		p.brokerHTTP = &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{Proxy: nil}}
	}

	p.roots, p.lookup, p.services = opts.UpstreamRoots, lookup, cfg.Services

	var intercepted []string
	for _, pol := range cfg.Jobs {
		j, err := p.newJob(pol)
		if err != nil {
			return nil, err
		}
		if pol.InterceptTLS {
			for h := range j.hosts {
				intercepted = append(intercepted, h)
			}
		}
		p.jobs[pol.TokenSHA256] = j
	}
	if cfg.Tickets != nil {
		p.tickets, p.scopes = cfg.Tickets, map[string]TicketScope{}
		p.ticketKeys = append(p.ticketKeys, opts.TicketKeys...)
		for _, file := range cfg.Tickets.PublicKeyFiles {
			key, err := ticket.LoadPublic(file)
			if err != nil {
				return nil, fmt.Errorf("tickets: public key %s: %w", file, err)
			}
			p.ticketKeys = append(p.ticketKeys, key)
		}
		if len(p.ticketKeys) == 0 {
			return nil, errors.New("tickets: no public key to verify tickets with")
		}
		for _, sc := range cfg.Tickets.Scopes {
			for i, h := range sc.Hosts {
				n, err := normalizeHostPort(h, "")
				if err != nil {
					return nil, err
				}
				sc.Hosts[i] = n
				if sc.InterceptTLS {
					intercepted = append(intercepted, n)
				}
			}
			p.scopes[sc.App+"/"+sc.Env] = sc
		}
	}
	for name, svc := range cfg.Services {
		// Fail at startup, not on first use, if a service's credential is missing.
		if v, ok := lookup(svc.ValueEnv); !ok || v == "" {
			return nil, fmt.Errorf("service %q: environment variable %s is not set", name, svc.ValueEnv)
		}
		// Service calls are always intercepted: the proxy has to see the
		// request to attach the credential and check the path.
		n, err := normalizeHostPort(svc.Host, "")
		if err != nil {
			return nil, err
		}
		intercepted = append(intercepted, n)
	}
	if len(intercepted) > 0 {
		ca, err := newCA(intercepted)
		if err != nil {
			return nil, err
		}
		p.ca = ca
	}
	return p, nil
}

// newJob builds the run-time state for one job's policy.
func (p *Proxy) newJob(pol Policy) (*job, error) {
	j := &job{
		policy: pol, hosts: map[string]bool{}, methods: map[string]bool{},
		sessions: map[string]session{}, sessionHeaders: map[string]bool{},
		stats: map[string]*PersonaStats{}, brokered: map[string]brokered{},
	}
	for _, h := range pol.AllowedHosts {
		n, err := normalizeHostPort(h, "")
		if err != nil {
			return nil, err
		}
		j.hosts[n] = true
	}
	methods := pol.Methods
	if len(methods) == 0 {
		methods = []string{http.MethodGet, http.MethodHead, http.MethodOptions}
	}
	for _, m := range methods {
		j.methods[strings.ToUpper(m)] = true
	}
	for name, per := range pol.Personas {
		s := session{header: http.CanonicalHeaderKey(per.Header), prefix: per.Prefix, broker: per.Broker, hosts: map[string]bool{}}
		if !per.Broker {
			value, ok := p.lookup(per.ValueEnv)
			if !ok || value == "" {
				return nil, fmt.Errorf("job %q: persona %q: environment variable %s is not set", pol.JobID, name, per.ValueEnv)
			}
			s.value = per.Prefix + value
		}
		for _, h := range per.Hosts {
			n, err := normalizeHostPort(h, "")
			if err != nil {
				return nil, err
			}
			if !j.hosts[n] {
				return nil, fmt.Errorf("job %q: persona %q: host %s is outside the job's scope", pol.JobID, name, n)
			}
			s.hosts[n] = true
		}
		j.sessions[name] = s
		j.sessionHeaders[s.header] = true
		j.stats[name] = &PersonaStats{}
	}
	j.services = map[string]*service{}
	for _, name := range pol.Services {
		cfg, ok := p.services[name]
		if !ok {
			return nil, fmt.Errorf("job %q: service %q is not configured", pol.JobID, name)
		}
		value, _ := p.lookup(cfg.ValueEnv)
		host, err := normalizeHostPort(cfg.Host, "")
		if err != nil {
			return nil, err
		}
		if j.hosts[host] {
			return nil, fmt.Errorf("job %q: service %q is also one of the job's targets", pol.JobID, name)
		}
		svc := &service{name: name, header: http.CanonicalHeaderKey(cfg.Header), value: cfg.Prefix + value,
			methods: map[string]bool{}, prefixes: cfg.PathPrefixes, loopback: cfg.AllowLoopback, redact: !cfg.NoRedaction}
		methods := cfg.Methods
		if len(methods) == 0 {
			methods = []string{http.MethodPost}
		}
		for _, m := range methods {
			svc.methods[strings.ToUpper(m)] = true
		}
		j.services[host] = svc
	}
	j.transport = &http.Transport{
		Proxy:                 nil, // never chain to another proxy
		DialContext:           p.safeDial(j),
		TLSClientConfig:       &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS12},
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	return j, nil
}

// jobFromTicket verifies a ticket and turns it into a job, or says why not.
// The ticket's signature proves the orchestrator issued it; the proxy's own
// scopes then bound what it may ask for, so a stolen signing key still
// cannot aim a job outside the hosts configured here.
func (p *Proxy) jobFromTicket(user, token string) (*job, error) {
	c, err := ticket.Verify(p.ticketKeys, token, time.Now(), p.tickets.MaxTTL())
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(user), []byte(c.JobID)) != 1 {
		return nil, errors.New("ticket is for another job")
	}
	sc, ok := p.scopes[c.App+"/"+c.Env]
	if !ok {
		return nil, fmt.Errorf("no ticket scope for %s/%s", c.App, c.Env)
	}
	if c.MaxRequests > p.tickets.MaxRequests {
		return nil, errors.New("ticket budget exceeds the proxy's limit")
	}
	allowedHost := map[string]bool{}
	for _, h := range sc.Hosts {
		allowedHost[h] = true
	}
	for _, h := range c.Hosts {
		n, err := normalizeHostPort(h, "")
		if err != nil || !allowedHost[n] {
			return nil, fmt.Errorf("ticket names host %q, outside the scope for %s/%s", h, c.App, c.Env)
		}
	}
	ceiling := sc.Methods
	if len(ceiling) == 0 {
		ceiling = []string{http.MethodGet, http.MethodHead, http.MethodOptions}
	}
	allowedMethod := map[string]bool{}
	for _, m := range ceiling {
		allowedMethod[strings.ToUpper(m)] = true
	}
	for _, m := range c.Methods {
		if !allowedMethod[strings.ToUpper(m)] {
			return nil, fmt.Errorf("ticket allows method %q, outside the scope for %s/%s", m, c.App, c.Env)
		}
	}
	for _, d := range c.DenyPaths {
		if !strings.HasPrefix(d, "/") {
			return nil, errors.New("ticket deny path must start with /")
		}
	}
	allowedService := map[string]bool{}
	for _, name := range sc.Services {
		allowedService[name] = true
	}
	for _, name := range c.Services {
		if !allowedService[name] {
			return nil, fmt.Errorf("ticket asks for service %q, which the scope for %s/%s does not allow", name, c.App, c.Env)
		}
	}
	if len(c.Services) > 0 && (c.ServiceRequests <= 0 || c.ServiceRequests > p.tickets.MaxServiceRequests) {
		return nil, errors.New("ticket's service budget is missing or exceeds the proxy's limit")
	}
	pol := Policy{
		Services: c.Services, ServiceRequests: c.ServiceRequests,
		JobID: c.JobID, AllowedHosts: c.Hosts, Methods: c.Methods,
		DenyPaths:   append(append([]string{}, sc.DenyPaths...), c.DenyPaths...),
		MaxRequests: c.MaxRequests, InterceptTLS: sc.InterceptTLS, AllowLoopback: sc.AllowLoopback,
		App: c.App, Env: c.Env,
	}
	if len(c.Personas) > 0 {
		// Ticket personas always come from the identity broker, which makes
		// its own decision about each one.
		if p.brokerHTTP == nil || len(p.issuers) == 0 {
			return nil, errors.New("ticket names personas, but no identity broker is configured")
		}
		header, prefix := p.tickets.PersonaHeader, p.tickets.PersonaPrefix
		if header == "" {
			header, prefix = "Authorization", "Bearer "
		}
		pol.Personas = map[string]Persona{}
		for _, name := range c.Personas {
			if !personaName.MatchString(name) {
				return nil, fmt.Errorf("ticket persona %q is not a valid handle", name)
			}
			pol.Personas[name] = Persona{Header: header, Prefix: prefix, Broker: true}
		}
	}
	j, err := p.newJob(pol)
	if err != nil {
		return nil, err
	}
	j.expires = time.Unix(c.Expires, 0)
	return j, nil
}

// brokeredSession returns the persona's current token, fetching a new one
// from the identity broker when none is cached or the cached one has under
// thirty seconds left. On failure it returns a block reason.
func (p *Proxy) brokeredSession(ctx context.Context, j *job, persona string) (token, reason string) {
	j.brokerMu.Lock()
	defer j.brokerMu.Unlock()
	if s, ok := j.brokered[persona]; ok && time.Until(s.expires) > 30*time.Second {
		return s.token, ""
	}
	body, _ := json.Marshal(map[string]string{
		"job_id": j.policy.JobID, "app": j.policy.App, "env": j.policy.Env, "persona": persona,
	})
	fail := func(why string) (string, string) {
		p.log.Error("session", "job", j.policy.JobID, "persona", persona, "err", why)
		return "", ReasonSessionUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.brokerURL+"/v1/sessions", bytes.NewReader(body))
	if err != nil {
		return fail(err.Error())
	}
	req.Header.Set("Authorization", "Bearer "+p.brokerToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.brokerHTTP.Do(req)
	if err != nil {
		return fail("broker unreachable: " + err.Error())
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Sprintf("broker answered status %d", resp.StatusCode))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil || out.AccessToken == "" {
		return fail("broker answer has no session")
	}
	// The broker is trusted to have signed in properly, so the signature is
	// not re-checked here. Where the token came from and how long it lasts
	// are checked again, independently of the broker.
	claims, err := oidc.Unverified(out.AccessToken)
	if err != nil {
		return fail("session is not a token: " + err.Error())
	}
	if !p.issuers[claims.Issuer] {
		p.log.Error("session", "job", j.policy.JobID, "persona", persona, "err", "issuer not on the allowlist", "issuer", claims.Issuer)
		return "", ReasonSessionIssuer
	}
	if time.Until(claims.ExpiresAt()) <= 0 {
		return fail("broker supplied an expired session")
	}
	j.brokered[persona] = brokered{token: out.AccessToken, expires: claims.ExpiresAt()}
	p.log.Info("session", "job", j.policy.JobID, "persona", persona, "issuer", claims.Issuer, "expires_at", claims.Expires)
	return out.AccessToken, ""
}

// CACertPEM returns the interception CA certificate, or nil when no job
// intercepts TLS.
func (p *Proxy) CACertPEM() []byte {
	if p.ca == nil {
		return nil
	}
	return p.ca.CertPEM()
}

// ServeHTTP authenticates the job, then handles a proxied request or tunnel.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect && !r.URL.IsAbs() {
		p.serveLocal(w, r)
		return
	}
	j := p.authenticate(r)
	if j == nil {
		p.requireAuth(w, r)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, j)
		return
	}
	if r.URL.Scheme != "http" {
		http.Error(w, "use CONNECT for https targets", http.StatusBadRequest)
		return
	}
	hostport, err := normalizeHostPort(r.URL.Host, "80")
	if err != nil {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	if !j.hosts[hostport] && j.services[hostport] == nil {
		p.block(w, r, j, http.StatusForbidden, ReasonHostNotInScope)
		return
	}
	p.forward(w, r, j, hostport)
}

func (p *Proxy) requireAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="seamline"`)
	http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
	p.log.Warn("request", "decision", "deny", "reason", "unauthenticated", "host", r.Host)
}

// serveLocal answers requests addressed to the proxy itself.
func (p *Proxy) serveLocal(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.seamline/ca.pem":
		// The CA certificate is public. Only plugin containers should trust it.
		if p.ca == nil {
			http.Error(w, "no job intercepts TLS", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(p.ca.CertPEM())
	case "/.seamline/stats":
		j := p.authenticate(r)
		if j == nil {
			p.requireAuth(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(j.snapshot())
	default:
		http.Error(w, "this is a forward proxy; send an absolute http:// URL or use CONNECT", http.StatusBadRequest)
	}
}

// Stats returns a job's totals by job ID.
func (p *Proxy) Stats(jobID string) (Stats, bool) {
	p.jobsMu.RLock()
	defer p.jobsMu.RUnlock()
	for _, j := range p.jobs {
		if j.policy.JobID == jobID {
			return j.snapshot(), true
		}
	}
	return Stats{}, false
}

func (j *job) snapshot() Stats {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := Stats{JobID: j.policy.JobID, Requests: j.used.Load(), Personas: map[string]PersonaStats{}, ServiceRequests: j.serviceUsed.Load(), ServiceRedactions: j.redactions.Load()}
	for name, s := range j.stats {
		out.Personas[name] = *s
	}
	return out
}

func (j *job) record(persona string, status int) {
	if persona == "" {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.stats[persona]
	switch {
	case status >= 200 && status < 400:
		s.Authenticated++
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		s.Rejected++
	default:
		s.Other++
	}
}

// authenticate maps the Proxy-Authorization header to a job. The username is
// the job ID and the password is the job token.
func (p *Proxy) authenticate(r *http.Request) *job {
	const prefix = "Basic "
	h := r.Header.Get("Proxy-Authorization")
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return nil
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return nil
	}
	sum := sha256.Sum256([]byte(pass))
	key := hex.EncodeToString(sum[:])
	p.jobsMu.RLock()
	j := p.jobs[key]
	p.jobsMu.RUnlock()
	if j == nil && p.tickets != nil && ticket.Looks(pass) {
		j = p.admitTicket(key, user, pass)
	}
	if j == nil || subtle.ConstantTimeCompare([]byte(user), []byte(j.policy.JobID)) != 1 {
		return nil
	}
	if !j.expires.IsZero() && !time.Now().Before(j.expires) {
		p.jobsMu.Lock()
		delete(p.jobs, key)
		p.jobsMu.Unlock()
		return nil
	}
	return j
}

// admitTicket verifies a ticket seen for the first time and records its job,
// so the job's budget and statistics persist across requests. Expired ticket
// jobs are dropped on the way.
func (p *Proxy) admitTicket(key, user, token string) *job {
	j, err := p.jobFromTicket(user, token)
	if err != nil {
		p.log.Warn("ticket", "decision", "deny", "job", user, "reason", err.Error())
		return nil
	}
	p.jobsMu.Lock()
	defer p.jobsMu.Unlock()
	if existing := p.jobs[key]; existing != nil {
		return existing // another request admitted the same ticket first
	}
	now := time.Now()
	for k, old := range p.jobs {
		if !old.expires.IsZero() && !now.Before(old.expires) {
			delete(p.jobs, k)
		}
	}
	p.jobs[key] = j
	p.log.Info("ticket", "decision", "admit", "job", j.policy.JobID, "app", j.policy.App, "env", j.policy.Env,
		"hosts", j.policy.AllowedHosts, "personas", len(j.policy.Personas), "expires_at", j.expires.Unix())
	return j
}

// forward applies the job's request rules, attaches a persona's session and
// relays the request. r.URL must be absolute and its host already in scope.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, j *job, hostport string) {
	if svc := j.services[hostport]; svc != nil {
		p.forwardService(w, r, j, svc, hostport)
		return
	}
	switch {
	case !j.methods[r.Method]:
		p.block(w, r, j, http.StatusForbidden, ReasonMethodNotAllowed)
		return
	case pathDenied(j.policy.DenyPaths, r.URL.Path):
		p.block(w, r, j, http.StatusForbidden, ReasonPathDenied)
		return
	}

	persona := r.Header.Get(PersonaHeader)
	if persona == "" {
		persona = j.policy.DefaultPersona
	}
	var sess session
	if persona != "" {
		var ok bool
		if sess, ok = j.sessions[persona]; !ok {
			p.block(w, r, j, http.StatusForbidden, ReasonPersonaUnknown)
			return
		}
		if len(sess.hosts) > 0 && !sess.hosts[hostport] {
			p.block(w, r, j, http.StatusForbidden, ReasonPersonaWrongHost)
			return
		}
	}
	sessionValue := sess.value
	if sess.broker {
		// Resolved before the budget is spent: a request that cannot be
		// authenticated is not sent at all, rather than sent bare.
		token, reason := p.brokeredSession(r.Context(), j, persona)
		if reason != "" {
			p.block(w, r, j, http.StatusBadGateway, reason)
			return
		}
		sessionValue = sess.prefix + token
	}
	if !j.spend() {
		p.block(w, r, j, http.StatusTooManyRequests, ReasonBudgetExhausted)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	stripHopHeaders(out.Header)
	stripReserved(out.Header)
	// A plugin never supplies credentials of its own for a header the
	// harness manages.
	for h := range j.sessionHeaders {
		out.Header.Del(h)
	}
	if persona != "" {
		out.Header.Set(sess.header, sessionValue)
	}

	resp, err := j.transport.RoundTrip(out)
	if err != nil {
		var be *blockError
		if errors.As(err, &be) {
			p.block(w, r, j, http.StatusForbidden, be.reason)
			return
		}
		http.Error(w, "upstream error", http.StatusBadGateway)
		p.log.Error("request", "decision", "error", "job", j.policy.JobID, "host", hostport, "err", err.Error())
		return
	}
	defer resp.Body.Close()
	j.record(persona, resp.StatusCode)

	stripHopHeaders(resp.Header)
	if persona != "" {
		// Sessions stay in the proxy: a cookie the app sets for a persona is
		// not handed to the plugin.
		resp.Header.Del("Set-Cookie")
	}
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	p.log.Info("request", "decision", "allow", "job", j.policy.JobID, "method", r.Method,
		"scheme", r.URL.Scheme, "host", hostport, "path", r.URL.Path, "persona", persona, "status", resp.StatusCode)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request, j *job) {
	hostport, err := normalizeHostPort(r.Host, "")
	if err != nil {
		http.Error(w, "CONNECT needs host:port", http.StatusBadRequest)
		return
	}
	switch {
	case j.services[hostport] != nil:
		// A service is never tunnelled blind.
		p.intercept(w, r, j, hostport)
	case !j.policy.InterceptTLS && !j.policy.AllowTunnel:
		p.block(w, r, j, http.StatusForbidden, ReasonTunnelNotAllowed)
	case !j.hosts[hostport]:
		p.block(w, r, j, http.StatusForbidden, ReasonHostNotInScope)
	case j.policy.InterceptTLS:
		p.intercept(w, r, j, hostport)
	default:
		p.tunnel(w, r, j, hostport)
	}
}

// intercept terminates the client's TLS with a certificate from the proxy's
// CA, then treats each request inside like any other proxied request.
func (p *Proxy) intercept(w http.ResponseWriter, r *http.Request, j *job, hostport string) {
	host, port, _ := net.SplitHostPort(hostport)
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "interception not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	conn := tls.Server(&bufferedConn{Conn: client, r: buf.Reader}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.ca.leafFor(host)
		},
	})
	ln := newOneConnListener(conn)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, inner *http.Request) {
			// The request inside the tunnel must be for the host the tunnel
			// was opened to.
			if got, err := normalizeHostPort(inner.Host, port); err != nil || got != hostport {
				p.block(w, inner, j, http.StatusForbidden, ReasonHostNotInScope)
				return
			}
			inner.URL.Scheme = "https"
			inner.URL.Host = hostport
			p.forward(w, inner, j, hostport)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				ln.Close()
			}
		},
	}
	_ = srv.Serve(ln)
}

// tunnel relays an encrypted connection without inspecting it.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, j *job, hostport string) {
	if !j.spend() {
		p.block(w, r, j, http.StatusTooManyRequests, ReasonBudgetExhausted)
		return
	}
	upstream, err := p.safeDial(j)(r.Context(), "tcp", hostport)
	if err != nil {
		var be *blockError
		if errors.As(err, &be) {
			p.block(w, r, j, http.StatusForbidden, be.reason)
			return
		}
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "tunnelling not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	p.log.Info("tunnel", "decision", "allow", "job", j.policy.JobID, "host", hostport,
		"note", "encrypted tunnel: methods, paths and personas are not applied")
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, buf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	client.Close()
	upstream.Close()
}

// spend takes one request from the job's budget.
// forwardService sends a request to a service the job is allowed to call,
// with the service's credential attached. Only the listed methods and path
// prefixes pass, and the calls have their own budget.
func (p *Proxy) forwardService(w http.ResponseWriter, r *http.Request, j *job, svc *service, hostport string) {
	clean := path.Clean("/" + r.URL.Path)
	allowed := false
	for _, pre := range svc.prefixes {
		pre = strings.TrimRight(pre, "/")
		if clean == pre || strings.HasPrefix(clean, pre+"/") {
			allowed = true
		}
	}
	switch {
	case !svc.methods[r.Method]:
		p.block(w, r, j, http.StatusForbidden, ReasonMethodNotAllowed)
		return
	case !allowed || clean != r.URL.Path:
		p.block(w, r, j, http.StatusForbidden, ReasonServicePath)
		return
	case j.serviceUsed.Add(1) > j.policy.ServiceRequests:
		p.block(w, r, j, http.StatusTooManyRequests, ReasonBudgetExhausted)
		return
	}
	// The body is read whole, so it can be redacted before it leaves.
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxServiceBody+1))
	if err != nil || len(body) > MaxServiceBody {
		p.block(w, r, j, http.StatusRequestEntityTooLarge, ReasonServiceBody)
		return
	}
	removed := 0
	if svc.redact && len(body) > 0 {
		// This is where data leaves the harness, so it is checked here
		// whatever the plugin did or did not do.
		body, removed = redact.JSON(body)
		j.redactions.Add(int64(removed))
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.Header.Del("Content-Length")
	out.TransferEncoding = nil
	stripHopHeaders(out.Header)
	stripReserved(out.Header)
	// The plugin supplies no credential of its own, in any of the usual places.
	for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key", "Cookie", svc.header} {
		out.Header.Del(h)
	}
	out.Header.Set(svc.header, svc.value)

	resp, err := j.transport.RoundTrip(out)
	if err != nil {
		var be *blockError
		if errors.As(err, &be) {
			p.block(w, r, j, http.StatusForbidden, be.reason)
			return
		}
		http.Error(w, "service error", http.StatusBadGateway)
		p.log.Error("service", "decision", "error", "job", j.policy.JobID, "service", svc.name, "err", err.Error())
		return
	}
	defer resp.Body.Close()
	stripHopHeaders(resp.Header)
	resp.Header.Del("Set-Cookie")
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	p.log.Info("service", "decision", "allow", "job", j.policy.JobID, "service", svc.name, "method", r.Method,
		"path", r.URL.Path, "status", resp.StatusCode, "redactions", removed)
}

func (j *job) spend() bool {
	n := j.used.Add(1)
	return j.policy.MaxRequests == 0 || n <= j.policy.MaxRequests
}

func (p *Proxy) block(w http.ResponseWriter, r *http.Request, j *job, status int, reason string) {
	w.Header().Set("X-Seamline-Block-Reason", reason)
	http.Error(w, "blocked by scope proxy: "+reason, status)
	p.log.Warn("request", "decision", "block", "reason", reason, "job", j.policy.JobID,
		"method", r.Method, "host", r.Host, "path", r.URL.Path)
}

// safeDial resolves the target itself and connects to the address it
// checked, so a name cannot resolve to one address for the check and
// another for the connection.
func (p *Proxy) safeDial(j *job) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, err
		}
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			ips = []netip.Addr{ip}
		} else if ips, err = p.resolver.LookupNetIP(ctx, "ip", host); err != nil {
			return nil, err
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			svc := j.services[addr]
			if !ipAllowed(ip, j.policy.AllowLoopback || (svc != nil && svc.loopback)) {
				continue
			}
			d := net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
		}
		return nil, &blockError{reason: ReasonAddressBlocked}
	}
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func stripHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopHeaders {
		h.Del(name)
	}
}

// stripReserved removes harness-only headers so they never reach a target.
func stripReserved(h http.Header) {
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), strings.ToLower(ReservedHeaderPrefix)) {
			h.Del(name)
		}
	}
}

// bufferedConn reads through the buffer left over from hijacking.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// oneConnListener hands a single connection to an http.Server.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	gave atomic.Bool
	done chan struct{}
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: c, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.gave.CompareAndSwap(false, true) {
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
