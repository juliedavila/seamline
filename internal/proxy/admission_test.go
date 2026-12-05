package proxy

import (
	"strings"
	"testing"
)

// Claim: a job cannot use a service whose host is also one of the job's
// targets. A service host gets the service's credential attached, so a
// target that doubled as one would be sent a key meant for something else.
func TestAServiceCannotAlsoBeOneOfTheJobsTargets(t *testing.T) {
	config := func(serviceHost string) Config {
		return Config{
			Services: map[string]Service{"model": {Host: serviceHost, Header: "x-api-key", ValueEnv: "MODEL_KEY", PathPrefixes: []string{"/v1/messages"}}},
			Jobs: []Policy{{JobID: "j", MaxRequests: 10, TokenSHA256: hashToken("t"), AllowedHosts: []string{"app.example.test:443"},
				Services: []string{"model"}, ServiceRequests: 2}},
		}
	}
	opts := Options{LookupEnv: env(map[string]string{"MODEL_KEY": "sk-model-secret"})}
	if _, err := NewWithOptions(config("api.example.test:443"), nil, opts); err != nil {
		t.Fatalf("a service on its own host was refused: %v", err)
	}
	// The same host, spelled differently, is still the same host.
	for _, host := range []string{"app.example.test:443", "APP.example.test.:443"} {
		_, err := NewWithOptions(config(host), nil, opts)
		if err == nil {
			t.Errorf("service host %s: a service that is also a target was accepted", host)
		} else if !strings.Contains(err.Error(), "is also one of the job's targets") {
			t.Errorf("service host %s: error %q does not say the service is also a target", host, err)
		}
	}
}

// Claim: two fixed jobs cannot share a token. The proxy finds a job by its
// token, so a shared one would leave the second job unreachable or let one
// job's token stand for another's.
func TestTwoFixedJobsCannotShareAToken(t *testing.T) {
	first := Policy{JobID: "j", MaxRequests: 10, TokenSHA256: hashToken("t"), AllowedHosts: []string{"a.example.test:443"}}
	second := Policy{JobID: "k", MaxRequests: 10, TokenSHA256: hashToken("t"), AllowedHosts: []string{"b.example.test:443"}}
	err := (Config{Jobs: []Policy{first, second}}).Validate()
	if err == nil {
		t.Fatal("two jobs with one token were accepted")
	}
	if !strings.Contains(err.Error(), "token is shared with another job") {
		t.Errorf("error %q does not say the token is shared", err)
	}
	second.TokenSHA256 = hashToken("u")
	if err := (Config{Jobs: []Policy{first, second}}).Validate(); err != nil {
		t.Errorf("two jobs with their own tokens were refused: %v", err)
	}
}
