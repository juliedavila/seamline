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
// at once. When overlap is expected, each run waits until that many are in
// progress, so the test does not depend on how long a plugin takes.
type overlap struct {
	orchestrator.Runner
	mu      sync.Mutex
	now, at int
	want    int
	reached chan struct{}
}

func (o *overlap) Run(ctx context.Context, s orchestrator.Spec) (int, error) {
	// The sign-in checks run alone, before and after the plugins.
	if strings.Contains(s.JobID, "canary") {
		return o.Runner.Run(ctx, s)
	}
	o.mu.Lock()
	o.now++
	if o.now > o.at {
		o.at = o.now
	}
	if o.want > 1 && o.now == o.want {
		select {
		case <-o.reached:
		default:
			close(o.reached)
		}
	}
	o.mu.Unlock()
	if o.want > 1 {
		select {
		case <-o.reached:
		case <-time.After(10 * time.Second): // never reached: the test reports it
		}
	}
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
		watch := &overlap{Runner: r.orch.Runner, want: parallel, reached: make(chan struct{})}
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
