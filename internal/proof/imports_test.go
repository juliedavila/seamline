package proof

import (
	"os/exec"
	"strings"
	"testing"
)

// The import graph is part of the design: what a component cannot import,
// it cannot come to hold. CONTRIBUTING.md states these rules; this test
// keeps them true.
func TestTheImportGraphKeepsTheTrustBoundaries(t *testing.T) {
	const module = "github.com/juliedavila/seamline/"
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Imports " "}}`, module+"...").Output()
	if err != nil {
		t.Skipf("go list is not available: %v", err)
	}
	imports := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		pkg := strings.TrimPrefix(fields[0], module)
		for _, dep := range fields[1:] {
			if strings.HasPrefix(dep, module) {
				imports[pkg] = append(imports[pkg], strings.TrimPrefix(dep, module))
			}
		}
	}
	if len(imports["internal/proxy"]) == 0 {
		t.Fatal("the package list is empty; the test would prove nothing")
	}
	under := func(pkg, prefix string) bool { return pkg == prefix || strings.HasPrefix(pkg, prefix+"/") }
	rules := []struct {
		from, why string
		forbidden []string
	}{
		{"internal/plugins", "a plugin must not be able to hold a key, a session or the registry",
			[]string{"internal/proxy", "internal/broker", "internal/ticket", "internal/orchestrator", "internal/server", "internal/sink", "internal/gate"}},
		{"cmd/plugin-", "a plugin binary carries only its plugin",
			[]string{"internal/proxy", "internal/broker", "internal/ticket", "internal/orchestrator", "internal/server"}},
		{"internal/pluginkit", "the plugin runtime is as untrusted as a plugin",
			[]string{"internal/proxy", "internal/broker", "internal/ticket", "internal/orchestrator", "internal/server"}},
		{"internal/proxy", "the proxy trusts a signed ticket, not the harness process",
			[]string{"internal/orchestrator", "internal/server", "internal/broker", "internal/plugins"}},
		{"internal/broker", "the broker trusts its own policy, not the harness process",
			[]string{"internal/orchestrator", "internal/server", "internal/proxy", "internal/plugins"}},
		{"internal/orchestrator", "the harness reaches the proxy and broker over the network",
			[]string{"internal/proxy", "internal/broker", "internal/plugins", "internal/server"}},
	}
	for pkg, deps := range imports {
		for _, rule := range rules {
			if !under(pkg, rule.from) && (!strings.HasSuffix(rule.from, "-") || !strings.HasPrefix(pkg, rule.from)) {
				continue
			}
			for _, dep := range deps {
				for _, bad := range rule.forbidden {
					if under(dep, bad) {
						t.Errorf("%s imports %s: %s", pkg, dep, rule.why)
					}
				}
			}
		}
	}
}
