// Forwarding to services such as the model API: the proxy attaches the
// credential and redacts request bodies.

package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/juliedavila/seamline/internal/redact"
)

// spend takes one request from the job's budget.
// forwardService sends a request to a service the job is allowed to call,
// with the service's credential attached. Only the listed methods and path
// prefixes pass, and the calls have their own budget.
func (p *Proxy) forwardService(w http.ResponseWriter, r *http.Request, j *job, svc *service) {
	clean := path.Clean("/" + r.URL.Path)
	allowed := svc.allowsPath(clean)
	switch {
	case r.URL.Scheme != "https" && !svc.plain:
		// The proxy attaches the service's credential. Sent without TLS it
		// would cross the network in the clear.
		p.block(w, r, j, http.StatusForbidden, ReasonServiceNeedsTLS)
		return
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
	out := svc.outbound(r, body)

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
	// The service's key stays in the proxy even if the service echoes it.
	bare := svc.value
	if _, after, ok := strings.Cut(svc.value, " "); ok {
		bare = after // "Bearer <key>": look for the key on its own as well
	}
	if dropped := dropHeadersCarrying(resp.Header, svc.value, bare); len(dropped) > 0 {
		p.log.Warn("service", "decision", "strip", "job", j.policy.JobID, "service", svc.name,
			"reason", "the response echoed the service credential", "headers", dropped)
	}
	relay(w, resp)
	p.log.Info("service", "decision", "allow", "job", j.policy.JobID, "service", svc.name, "method", r.Method,
		"path", r.URL.Path, "status", resp.StatusCode, "redactions", removed)
}

// allowsPath reports whether a cleaned path falls under one of the
// service's path prefixes.
func (svc *service) allowsPath(clean string) bool {
	allowed := false
	for _, pre := range svc.prefixes {
		pre = strings.TrimRight(pre, "/")
		if clean == pre || strings.HasPrefix(clean, pre+"/") {
			allowed = true
		}
	}
	return allowed
}

// outbound copies a plugin's request for sending to the service, with the
// given body and the service's credential in place of any the plugin sent.
func (svc *service) outbound(r *http.Request, body []byte) *http.Request {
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
	return out
}
