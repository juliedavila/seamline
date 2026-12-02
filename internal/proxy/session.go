// Persona sessions fetched from the identity broker.

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/juliedavila/seamline/internal/oidc"
)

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
