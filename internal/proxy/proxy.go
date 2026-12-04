package proxy

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juliedavila/seamline/internal/callerauth"
	"github.com/juliedavila/seamline/internal/sigv4"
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
	// BrokerAWS supplies the AWS credentials the proxy proves its role
	// with. Nil means the workload's own. For tests.
	BrokerAWS *sigv4.Provider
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
	// passHeaders are credential headers the plugin may send itself.
	passHeaders map[string]bool
	used        atomic.Int64
	services    map[string]*service // by host:port
	serviceUsed atomic.Int64
	redactions  atomic.Int64
	transport   *http.Transport

	mu    sync.Mutex
	stats map[string]*PersonaStats

	// brokerMu guards the two maps and is never held across a call to the
	// broker. fetching has one lock per persona, held while that persona's
	// session is fetched, so requests for the same persona wait for one
	// fetch and requests for other personas do not wait at all.
	brokerMu sync.Mutex
	brokered map[string]brokered
	fetching map[string]*sync.Mutex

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

	brokerURL  string
	brokerCred *callerauth.Credential
	brokerHTTP *http.Client
	issuers    map[string]bool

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
		cred, err := callerauth.NewCredential(cfg.Broker.client(), callerauth.ClientOptions{LookupEnv: lookup, AWS: opts.BrokerAWS})
		if err != nil {
			return nil, err
		}
		tlsConfig, err := cred.TLSConfig()
		if err != nil {
			return nil, err
		}
		p.brokerURL, p.brokerCred = strings.TrimRight(cfg.Broker.URL, "/"), cred
		// The broker is control plane: reached directly, never through
		// another proxy, and never with a job's dialer.
		p.brokerHTTP = &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig}}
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

func (p *Proxy) block(w http.ResponseWriter, r *http.Request, j *job, status int, reason string) {
	w.Header().Set("X-Seamline-Block-Reason", reason)
	http.Error(w, "blocked by scope proxy: "+reason, status)
	p.log.Warn("request", "decision", "block", "reason", reason, "job", j.policy.JobID,
		"method", r.Method, "host", r.Host, "path", r.URL.Path)
}
