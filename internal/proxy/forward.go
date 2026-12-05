// Forwarding to the app under test: plain HTTP, intercepted TLS and tunnels,
// with the dial-time check that keeps every connection inside the job's scope.

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// dialLimit is how long the proxy waits to connect to a target or service.
var dialLimit = 10 * time.Second

// forward applies the job's request rules, attaches a persona's session and
// relays the request. r.URL must be absolute and its host already in scope.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, j *job, hostport string) {
	if svc := j.services[hostport]; svc != nil {
		p.forwardService(w, r, j, svc)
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

	persona, sess, reason := j.personaFor(r, hostport)
	if reason != "" {
		p.block(w, r, j, http.StatusForbidden, reason)
		return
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

	out := j.outbound(r)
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
		// Nor is the session the proxy attached, if the app echoes it back.
		if dropped := dropHeadersCarrying(resp.Header, sessionValue, strings.TrimPrefix(sessionValue, sess.prefix)); len(dropped) > 0 {
			p.log.Warn("request", "decision", "strip", "job", j.policy.JobID, "host", hostport, "persona", persona,
				"reason", "the response echoed the persona's session", "headers", dropped)
		}
	}
	relay(w, resp)
	p.log.Info("request", "decision", "allow", "job", j.policy.JobID, "method", r.Method,
		"scheme", r.URL.Scheme, "host", hostport, "path", r.URL.Path, "persona", persona, "status", resp.StatusCode)
}

// personaFor picks the persona a request runs as: the one it names, or the
// job's default. It returns the persona's session, or the reason the
// request is blocked. An empty persona means the request goes out bare.
func (j *job) personaFor(r *http.Request, hostport string) (string, session, string) {
	persona := r.Header.Get(PersonaHeader)
	if persona == "" {
		persona = j.policy.DefaultPersona
	}
	var sess session
	if persona != "" {
		var ok bool
		if sess, ok = j.sessions[persona]; !ok {
			return persona, sess, ReasonPersonaUnknown
		}
		if len(sess.hosts) > 0 && !sess.hosts[hostport] {
			return persona, sess, ReasonPersonaWrongHost
		}
	}
	return persona, sess, ""
}

// outbound copies a plugin's request for sending to the target, without
// the headers that must not travel: hop-by-hop headers, the harness's own,
// and credentials.
func (j *job) outbound(r *http.Request) *http.Request {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	stripHopHeaders(out.Header)
	stripReserved(out.Header)
	// A plugin holds no credentials, so one it sends is one it should not
	// have: a token baked into its image, or one it read from a response.
	// They are dropped unless the scope lets that header through.
	for _, h := range credentialHeaders {
		if !j.passHeaders[h] {
			out.Header.Del(h)
		}
	}
	// And never for a header the harness manages, whatever the scope says.
	for h := range j.sessionHeaders {
		out.Header.Del(h)
	}
	return out
}

// relay writes a response's headers, status and body to the client.
func relay(w http.ResponseWriter, resp *http.Response) {
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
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
		p.intercept(w, j, hostport)
	case !j.policy.InterceptTLS && !j.policy.AllowTunnel:
		p.block(w, r, j, http.StatusForbidden, ReasonTunnelNotAllowed)
	case !j.hosts[hostport]:
		p.block(w, r, j, http.StatusForbidden, ReasonHostNotInScope)
	case j.policy.InterceptTLS:
		p.intercept(w, j, hostport)
	default:
		p.tunnel(w, r, j, hostport)
	}
}

// intercept terminates the client's TLS with a certificate from the proxy's
// CA, then treats each request inside like any other proxied request.
func (p *Proxy) intercept(w http.ResponseWriter, j *job, hostport string) {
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
	endAtExpiry(client, j)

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
				_ = ln.Close()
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
	endAtExpiry(client, j)
	endAtExpiry(upstream, j)

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, buf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	client.Close()
	upstream.Close()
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
			d := net.Dialer{Timeout: dialLimit}
			return d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(port)).String())
		}
		return nil, &blockError{reason: ReasonAddressBlocked}
	}
}

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// credentialHeaders are the request headers that carry a credential.
var credentialHeaders = []string{"Authorization", "Cookie", "X-Api-Key", "Api-Key"}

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

// endAtExpiry makes a connection stop working when the job's ticket
// expires. Expiry is checked when a connection is admitted; without this, a
// connection opened in time would go on carrying requests after it.
func endAtExpiry(c net.Conn, j *job) {
	if !j.expires.IsZero() {
		_ = c.SetDeadline(j.expires)
	}
}
