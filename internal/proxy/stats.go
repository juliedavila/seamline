// Per-job counters, served to the harness as evidence of what a job did.

package proxy

import (
	"net/http"
)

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

func (j *job) spend() bool {
	n := j.used.Add(1)
	return j.policy.MaxRequests == 0 || n <= j.policy.MaxRequests
}
