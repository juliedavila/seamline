package broker_test

import (
	"context"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/broker"
)

// Claim: a session token whose issuer is not the one the broker asked is
// discarded, even when that other issuer is itself on the allowlist. The
// threat model says this is checked on every token received.
func TestATokenFromAnotherIssuerIsDiscarded(t *testing.T) {
	idp := realm(t, "nonprod")
	other := realm(t, "another-nonprod")
	cfg := config(idp)
	cfg.AllowedIssuers = append(cfg.AllowedIssuers, other.Issuer())
	b := newBroker(t, cfg, nil)
	req := broker.Request{JobID: "j1", App: "orders-api", Env: "staging", Persona: "admin"}

	idp.TokenIssuer = other.Issuer()
	s, err := b.SessionFor(context.Background(), req)
	if err == nil || s.AccessToken != "" || !strings.Contains(err.Error(), "not the one requested") {
		t.Fatalf("session %+v, err %v", s, err)
	}
	// Nothing was cached from the refused sign-in.
	idp.TokenIssuer = ""
	if s, err := b.SessionFor(context.Background(), req); err != nil || s.Issuer != idp.Issuer() {
		t.Fatalf("after the issuer is right again: %+v, %v", s, err)
	}
}
