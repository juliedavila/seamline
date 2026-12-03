package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/broker"
	"github.com/juliedavila/seamline/internal/demoapi"
	"github.com/juliedavila/seamline/internal/orchestrator"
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
	// The registry's targets sit inside the proxy's ticket scopes, or every
	// ticket the orchestrator signs would be refused.
	reg, err := orchestrator.LoadRegistry("../../deploy/local/registry.json")
	if err != nil {
		t.Fatal(err)
	}
	if px.Tickets == nil {
		t.Fatal("the local proxy does not accept tickets")
	}
	// A first document needs security's approval. The local registry
	// carries one for the demo API's document, by hash; if the document
	// changes and the approval does not, every local scan stops at review.
	sum := sha256.Sum256(demoapi.OpenAPI())
	approvedDemo := false
	if g := reg.Apps["orders-api"].Gate; g != nil {
		for _, a := range g.IntentApprovals {
			approvedDemo = approvedDemo || a.DocumentSHA256 == hex.EncodeToString(sum[:])
		}
	}
	if !approvedDemo {
		t.Errorf("deploy/local/registry.json does not approve the demo API's document, sha256 %x", sum)
	}
	for appName, a := range reg.Apps {
		for envName, env := range a.Environments {
			inScope := map[string]bool{}
			for _, sc := range px.Tickets.Scopes {
				if sc.App == appName && sc.Env == envName {
					for _, h := range sc.Hosts {
						inScope[h] = true
					}
				}
			}
			for _, h := range env.Hosts {
				if !inScope[h] {
					t.Errorf("registry host %s for %s/%s is outside the proxy's ticket scope", h, appName, envName)
				}
			}
		}
		for _, persona := range a.Personas {
			if _, ok := br.Apps[appName].Personas[persona]; !ok {
				t.Errorf("registry persona %s is unknown to the broker", persona)
			}
		}
	}
	if len(br.NegativeTests) == 0 {
		t.Error("the local stack has no negative test")
	}
}

// TestAWSSecurityGroupDescriptionsUseAllowedCharacters guards a rule that
// terraform validate does not check: EC2 refuses a security group or rule
// description holding a character outside a short allowed set, and the
// apply fails at that rule. An apostrophe in the plugin-to-proxy rule did
// exactly that the first time this Terraform was applied to an emulator.
func TestAWSSecurityGroupDescriptionsUseAllowedCharacters(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/aws/network.tf")
	if err != nil {
		t.Fatal(err)
	}
	allowed := regexp.MustCompile(`^[a-zA-Z0-9. _\-:/()#,@\[\]+=&;{}!$*]*$`)
	interpolation := regexp.MustCompile(`\$\{[^}]*\}`)
	found := 0
	for i, line := range strings.Split(string(raw), "\n") {
		m := regexp.MustCompile(`^\s*description\s*=\s*"(.*)"\s*$`).FindStringSubmatch(line)
		if m == nil {
			continue
		}
		found++
		text := interpolation.ReplaceAllString(m[1], "x")
		if !allowed.MatchString(text) || len(text) > 255 {
			t.Errorf("deploy/aws/network.tf:%d: EC2 will refuse this description: %q", i+1, m[1])
		}
	}
	if found == 0 {
		t.Fatal("no descriptions found; the test would prove nothing")
	}
}
