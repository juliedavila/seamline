package orchestrator_test

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// overlap wraps a runner and records the most plugins it had in progress
// at once. Each run is held briefly so that overlap, when allowed, happens.
type overlap struct {
	orchestrator.Runner
	mu      sync.Mutex
	now, at int
}

func (o *overlap) Run(ctx context.Context, s orchestrator.Spec) (int, error) {
	o.mu.Lock()
	o.now++
	if o.now > o.at {
		o.at = o.now
	}
	o.mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	defer func() { o.mu.Lock(); o.now--; o.mu.Unlock() }()
	return o.Runner.Run(ctx, s)
}

// Claim: a profile's plugins run one at a time unless it says otherwise,
// and running them together changes how long a scan takes, not what it
// records: the same plugins in the same order, with the same findings.
func TestPluginsRunTogetherOnlyWhenTheProfileSaysSo(t *testing.T) {
	scan := func(parallel int) (orchestrator.Record, int, string) {
		t.Helper()
		r := newRig(t, "pw-admin-0001")
		app := r.orch.Registry.Apps["orders-api"]
		p := app.Profiles["release-deep"]
		p.Parallel = parallel
		app.Profiles["release-deep"] = p
		r.orch.Registry.Apps["orders-api"] = app
		watch := &overlap{Runner: r.orch.Runner}
		r.orch.Runner = watch
		rel := r.rel
		rel.Profile = "release-deep"
		rec, err := r.orch.Run(context.Background(), rel)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(rec.FindingsFile)
		if err != nil {
			t.Fatal(err)
		}
		// Which plugin reported each line, in file order.
		var order []string
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			for _, name := range p.Plugins {
				if strings.Contains(line, rec.RunID+"-"+name) {
					order = append(order, name)
				}
			}
		}
		return rec, watch.at, strings.Join(order, ",")
	}

	one, most, orderOne := scan(0)
	if most != 1 {
		t.Fatalf("with no setting, %d plugins ran at once", most)
	}
	two, most, orderTwo := scan(2)
	if most != 2 {
		t.Fatalf("with parallel 2, at most %d plugin ran at once", most)
	}
	if one.Status != orchestrator.StatusComplete || two.Status != one.Status {
		t.Fatalf("status: one at a time %q (%s), together %q (%s)", one.Status, one.Problem, two.Status, two.Problem)
	}
	if one.Findings == 0 || one.Findings != two.Findings {
		t.Errorf("findings: one at a time %d, together %d", one.Findings, two.Findings)
	}
	if len(two.Plugins) != 2 || two.Plugins[0].Plugin != "persona-swap" || two.Plugins[1].Plugin != "agent" {
		t.Errorf("plugin results are not in the profile's order: %+v", two.Plugins)
	}
	if orderOne == "" || orderOne != orderTwo {
		t.Errorf("findings file order: one at a time %q, together %q", orderOne, orderTwo)
	}
	if two.Canary == nil || two.CanaryAfter == nil {
		t.Error("a sign-in check was skipped")
	}
}

// Claim: a registry cannot ask for more plugins at once than the limit, or
// list one plugin twice in a profile.
func TestParallelAndDuplicatePluginsAreValidated(t *testing.T) {
	change := func(f func(*orchestrator.Profile)) error {
		r := newRig(t, "pw-admin-0001")
		app := r.orch.Registry.Apps["orders-api"]
		p := app.Profiles["release-deep"]
		f(&p)
		app.Profiles["release-deep"] = p
		r.orch.Registry.Apps["orders-api"] = app
		return r.orch.Registry.Validate()
	}
	if err := change(func(p *orchestrator.Profile) { p.Parallel = orchestrator.MaxParallel }); err != nil {
		t.Errorf("the limit itself was refused: %v", err)
	}
	for name, f := range map[string]func(*orchestrator.Profile){
		"negative":       func(p *orchestrator.Profile) { p.Parallel = -1 },
		"over the limit": func(p *orchestrator.Profile) { p.Parallel = orchestrator.MaxParallel + 1 },
		"a plugin twice": func(p *orchestrator.Profile) { p.Plugins = []string{"persona-swap", "persona-swap"} },
	} {
		if err := change(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
