package proof

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/juliedavila/seamline/internal/broker"
	"github.com/juliedavila/seamline/internal/proxy"
)

// The local stack's configuration files load, and they agree with each
// other about the one thing that must never drift: which issuers count as
// non-production.
func TestLocalStackConfigurationIsConsistent(t *testing.T) {
	px, err := proxy.LoadConfig("../../deploy/local/proxy.json")
	if err != nil {
		t.Fatal(err)
	}
	br, err := broker.LoadConfig("../../deploy/local/broker.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Config struct {
			Issuers []string `json:"nonproduction_issuers"`
			Apps    map[string]struct {
				Issuer   string   `json:"issuer"`
				Personas []string `json:"personas"`
			} `json:"apps"`
		} `json:"seamline_config"`
	}
	raw, err := os.ReadFile("../../deploy/local/opa/data.json")
	if err != nil || json.Unmarshal(raw, &policy) != nil {
		t.Fatalf("policy data: %v", err)
	}
	same := func(a, b []string) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}
	if !same(px.AllowedIssuers, br.AllowedIssuers) || !same(br.AllowedIssuers, policy.Config.Issuers) {
		t.Fatalf("issuer allowlists differ: proxy %v, broker %v, policy %v", px.AllowedIssuers, br.AllowedIssuers, policy.Config.Issuers)
	}
	job := px.Jobs[0]
	app, ok := br.Apps[job.App]
	if !ok {
		t.Fatalf("proxy job names app %q, which the broker does not know", job.App)
	}
	inPolicy := map[string]bool{}
	for _, p := range policy.Config.Apps[job.App].Personas {
		inPolicy[p] = true
	}
	for name, persona := range job.Personas {
		if !persona.Broker {
			t.Errorf("persona %s does not use the broker", name)
		}
		if _, ok := app.Personas[name]; !ok || !inPolicy[name] {
			t.Errorf("persona %s is missing from the broker or the policy", name)
		}
	}
	if len(br.NegativeTests) == 0 {
		t.Error("the local stack has no negative test")
	}
}
