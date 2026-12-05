// Admission: turning a caller's proxy credentials into a job, from static
// policy or from a signed ticket. Everything a job may do is fixed here.

package proxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/ticket"
)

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
		s, err := p.newSession(pol.JobID, name, per, j.hosts)
		if err != nil {
			return nil, err
		}
		j.sessions[name] = s
		j.sessionHeaders[s.header] = true
		j.stats[name] = &PersonaStats{}
	}
	j.passHeaders = map[string]bool{}
	for _, h := range pol.PassHeaders {
		j.passHeaders[http.CanonicalHeaderKey(h)] = true
	}
	j.services = map[string]*service{}
	for _, name := range pol.Services {
		host, svc, err := p.newService(pol.JobID, name, j.hosts)
		if err != nil {
			return nil, err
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

// newSession builds one persona's session for a job. A static session's
// value is read from the environment, and the persona's hosts must be
// among jobHosts, the job's own.
func (p *Proxy) newSession(jobID, name string, per Persona, jobHosts map[string]bool) (session, error) {
	s := session{header: http.CanonicalHeaderKey(per.Header), prefix: per.Prefix, broker: per.Broker, hosts: map[string]bool{}}
	if !per.Broker {
		value, ok := p.lookup(per.ValueEnv)
		if !ok || value == "" {
			return s, fmt.Errorf("job %q: persona %q: environment variable %s is not set", jobID, name, per.ValueEnv)
		}
		s.value = per.Prefix + value
	}
	for _, h := range per.Hosts {
		n, err := normalizeHostPort(h, "")
		if err != nil {
			return s, err
		}
		if !jobHosts[n] {
			return s, fmt.Errorf("job %q: persona %q: host %s is outside the job's scope", jobID, name, n)
		}
		s.hosts[n] = true
	}
	return s, nil
}

// newService builds a configured service as one job may use it, and returns
// it with its host:port. A service cannot be one of the job's own targets.
func (p *Proxy) newService(jobID, name string, jobHosts map[string]bool) (string, *service, error) {
	cfg, ok := p.services[name]
	if !ok {
		return "", nil, fmt.Errorf("job %q: service %q is not configured", jobID, name)
	}
	value, _ := p.lookup(cfg.ValueEnv)
	host, err := normalizeHostPort(cfg.Host, "")
	if err != nil {
		return "", nil, err
	}
	if jobHosts[host] {
		return "", nil, fmt.Errorf("job %q: service %q is also one of the job's targets", jobID, name)
	}
	svc := &service{name: name, header: http.CanonicalHeaderKey(cfg.Header), value: cfg.Prefix + value,
		methods: map[string]bool{}, prefixes: cfg.PathPrefixes, loopback: cfg.AllowLoopback, redact: !cfg.NoRedaction, plain: cfg.PlainHTTP}
	methods := cfg.Methods
	if len(methods) == 0 {
		methods = []string{http.MethodPost}
	}
	for _, m := range methods {
		svc.methods[strings.ToUpper(m)] = true
	}
	return host, svc, nil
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
	if err := checkTicketHosts(c, sc); err != nil {
		return nil, err
	}
	if err := checkTicketMethods(c, sc); err != nil {
		return nil, err
	}
	for _, d := range c.DenyPaths {
		if !strings.HasPrefix(d, "/") {
			return nil, errors.New("ticket deny path must start with /")
		}
	}
	if err := p.checkTicketServices(c, sc); err != nil {
		return nil, err
	}
	pol := Policy{
		Services: c.Services, ServiceRequests: c.ServiceRequests,
		JobID: c.JobID, AllowedHosts: c.Hosts, Methods: c.Methods,
		DenyPaths:   append(append([]string{}, sc.DenyPaths...), c.DenyPaths...),
		MaxRequests: c.MaxRequests, InterceptTLS: sc.InterceptTLS, AllowLoopback: sc.AllowLoopback,
		App: c.App, Env: c.Env, PassHeaders: sc.PassHeaders,
	}
	if len(c.Personas) > 0 {
		pol.Personas, err = p.ticketPersonas(c.Personas)
		if err != nil {
			return nil, err
		}
	}
	j, err := p.newJob(pol)
	if err != nil {
		return nil, err
	}
	j.expires = time.Unix(c.Expires, 0)
	return j, nil
}

// checkTicketHosts checks that every host a ticket names is in its scope.
func checkTicketHosts(c ticket.Claims, sc TicketScope) error {
	allowedHost := map[string]bool{}
	for _, h := range sc.Hosts {
		allowedHost[h] = true
	}
	for _, h := range c.Hosts {
		n, err := normalizeHostPort(h, "")
		if err != nil || !allowedHost[n] {
			return fmt.Errorf("ticket names host %q, outside the scope for %s/%s", h, c.App, c.Env)
		}
	}
	return nil
}

// checkTicketMethods checks that every method a ticket allows is one its
// scope allows. A scope that lists none allows GET, HEAD and OPTIONS.
func checkTicketMethods(c ticket.Claims, sc TicketScope) error {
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
			return fmt.Errorf("ticket allows method %q, outside the scope for %s/%s", m, c.App, c.Env)
		}
	}
	return nil
}

// checkTicketServices checks that every service a ticket asks for is one
// its scope allows, and that its service budget is within the proxy's limit.
func (p *Proxy) checkTicketServices(c ticket.Claims, sc TicketScope) error {
	allowedService := map[string]bool{}
	for _, name := range sc.Services {
		allowedService[name] = true
	}
	for _, name := range c.Services {
		if !allowedService[name] {
			return fmt.Errorf("ticket asks for service %q, which the scope for %s/%s does not allow", name, c.App, c.Env)
		}
	}
	if len(c.Services) > 0 && (c.ServiceRequests <= 0 || c.ServiceRequests > p.tickets.MaxServiceRequests) {
		return errors.New("ticket's service budget is missing or exceeds the proxy's limit")
	}
	return nil
}

// ticketPersonas turns the persona handles a ticket names into personas.
// Ticket personas always come from the identity broker, which makes
// its own decision about each one.
func (p *Proxy) ticketPersonas(names []string) (map[string]Persona, error) {
	if p.brokerHTTP == nil || len(p.issuers) == 0 {
		return nil, errors.New("ticket names personas, but no identity broker is configured")
	}
	header, prefix := p.tickets.PersonaHeader, p.tickets.PersonaPrefix
	if header == "" {
		header, prefix = "Authorization", "Bearer "
	}
	personas := map[string]Persona{}
	for _, name := range names {
		if !personaName.MatchString(name) {
			return nil, fmt.Errorf("ticket persona %q is not a valid handle", name)
		}
		personas[name] = Persona{Header: header, Prefix: prefix, Broker: true}
	}
	return personas, nil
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
