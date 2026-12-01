package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// blockError marks a connection the proxy refused to make.
type blockError struct{ reason string }

func (e *blockError) Error() string { return "blocked: " + e.reason }

type job struct {
	policy    Policy
	hosts     map[string]bool
	methods   map[string]bool
	used      atomic.Int64
	transport *http.Transport
}

// Proxy is an HTTP forward proxy that enforces one Policy per job.
type Proxy struct {
	jobs     map[string]*job // keyed by token SHA-256
	log      *slog.Logger
	resolver *net.Resolver
}

// New builds a Proxy from a validated configuration.
func New(cfg Config, log *slog.Logger) (*Proxy, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p := &Proxy{jobs: map[string]*job{}, log: log, resolver: net.DefaultResolver}
	for _, pol := range cfg.Jobs {
		j := &job{policy: pol, hosts: map[string]bool{}, methods: map[string]bool{}}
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
		j.transport = &http.Transport{
			Proxy:                 nil, // never chain to another proxy
			DialContext:           p.safeDial(j),
			MaxIdleConns:          16,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		}
		p.jobs[pol.TokenSHA256] = j
	}
	return p, nil
}

// ServeHTTP authenticates the job, then handles a proxied request or tunnel.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	j := p.authenticate(r)
	if j == nil {
		w.Header().Set("Proxy-Authenticate", `Basic realm="seamline"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		p.log.Warn("request", "decision", "deny", "reason", "unauthenticated", "host", r.Host)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, j)
		return
	}
	p.handleHTTP(w, r, j)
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
	j := p.jobs[hex.EncodeToString(sum[:])]
	if j == nil || subtle.ConstantTimeCompare([]byte(user), []byte(j.policy.JobID)) != 1 {
		return nil
	}
	return j
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request, j *job) {
	if !r.URL.IsAbs() || r.URL.Scheme != "http" {
		http.Error(w, "this is a forward proxy; send an absolute http:// URL or use CONNECT", http.StatusBadRequest)
		return
	}
	hostport, err := normalizeHostPort(r.URL.Host, "80")
	if err != nil {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	switch {
	case !j.hosts[hostport]:
		p.block(w, r, j, http.StatusForbidden, ReasonHostNotInScope)
		return
	case !j.methods[r.Method]:
		p.block(w, r, j, http.StatusForbidden, ReasonMethodNotAllowed)
		return
	case pathDenied(j.policy.DenyPaths, r.URL.Path):
		p.block(w, r, j, http.StatusForbidden, ReasonPathDenied)
		return
	case !j.spend():
		p.block(w, r, j, http.StatusTooManyRequests, ReasonBudgetExhausted)
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	stripHopHeaders(out.Header)
	stripReserved(out.Header)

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

	stripHopHeaders(resp.Header)
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	p.log.Info("request", "decision", "allow", "job", j.policy.JobID, "method", r.Method,
		"host", hostport, "path", r.URL.Path, "status", resp.StatusCode)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request, j *job) {
	hostport, err := normalizeHostPort(r.Host, "")
	if err != nil {
		http.Error(w, "CONNECT needs host:port", http.StatusBadRequest)
		return
	}
	switch {
	case !j.policy.AllowTunnel:
		p.block(w, r, j, http.StatusForbidden, ReasonTunnelNotAllowed)
		return
	case !j.hosts[hostport]:
		p.block(w, r, j, http.StatusForbidden, ReasonHostNotInScope)
		return
	case !j.spend():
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
		"note", "encrypted tunnel: methods and paths are not inspected")
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, buf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	client.Close()
	upstream.Close()
}

// spend takes one request from the job's budget.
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
			if !ipAllowed(ip, j.policy.AllowLoopback) {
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
