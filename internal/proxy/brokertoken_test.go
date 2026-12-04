package proxy

import (
	"context"
	"net/http"
	"testing"
)

// Claim: a broker token stored with a trailing newline, as a secret made
// from a file usually is, still works. Untrimmed, it is not a valid header
// value and every sign-in fails with "session_unavailable".
func TestABrokerTokenWithATrailingNewlineIsAccepted(t *testing.T) {
	cfg := brokerConfig("orders.example.test:443", "http://broker.example.test:8090", "https://id.example.test/realms/nonprod")
	p, err := NewWithOptions(cfg, nil, Options{LookupEnv: env(map[string]string{"BROKER_TOKEN": "proxy-to-broker\n"})})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "http://broker.example.test:8090/v1/sessions", nil)
	if err := p.brokerCred.Apply(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer proxy-to-broker" {
		t.Errorf("broker token header %q", got)
	}
	// Only whitespace is still no token.
	if _, err := NewWithOptions(cfg, nil, Options{LookupEnv: env(map[string]string{"BROKER_TOKEN": " \n"})}); err == nil {
		t.Error("a blank token was accepted")
	}
}
