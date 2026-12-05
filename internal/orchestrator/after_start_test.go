package orchestrator_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Claim: a run that goes wrong after it started ends as an error record, on
// disk too. It is not handed back as a bare error with run.json still
// saying "running".
func TestARunThatFailsAfterItStartedIsRecordedAsAnError(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	rel := r.rel
	// The document is there when the release is checked and cannot be read
	// once the run is under way.
	rel.OpenAPIFile = filepath.Join(t.TempDir(), "unreadable.json")
	if err := os.WriteFile(rel.OpenAPIFile, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	rec, err := r.orch.Run(context.Background(), rel)
	if err != nil {
		t.Fatalf("a started run returned a bare error: %v", err)
	}
	if rec.Status != orchestrator.StatusError || !strings.Contains(rec.Problem, "OpenAPI document") || rec.Finished.IsZero() {
		t.Fatalf("record: status %q problem %q finished %v", rec.Status, rec.Problem, rec.Finished)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(rec.FindingsFile), "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	var onDisk orchestrator.Record
	if err := json.Unmarshal(raw, &onDisk); err != nil || onDisk.Status != orchestrator.StatusError {
		t.Fatalf("on disk: %q (%v)", onDisk.Status, err)
	}
}

// Claim: a plugin gets its profile's minutes plus a short grace period and
// is then stopped, and the run is an error. Nothing but the plugin's own
// clock ends it here: the caller sets no deadline.
func TestAPluginIsStoppedWhenItsOwnTimeRunsOut(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.script(t, "fake", "sleep 60\n")
	defer orchestrator.ShortClock(4*time.Second, 200*time.Millisecond)()
	start := time.Now()
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if rec.Status != orchestrator.StatusError || len(rec.Plugins) != 1 || rec.Plugins[0].Status == orchestrator.StatusComplete {
		t.Fatalf("status %q, plugins %+v", rec.Status, rec.Plugins)
	}
	if took < 4*time.Second || took > 30*time.Second {
		t.Fatalf("stopped after %s; the limit was 4.2s", took)
	}
}

// Claim: a registry naming a plugin its runner cannot start does not load.
func TestARegistryWithAPluginTheRunnerCannotStartIsRefused(t *testing.T) {
	change := func(f func(*orchestrator.Registry)) error {
		r := newRig(t, "pw-admin-0001")
		f(&r.orch.Registry)
		return r.orch.Registry.Validate()
	}
	if err := change(func(*orchestrator.Registry) {}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		f    func(*orchestrator.Registry)
		want string
	}{
		"exec, plugin has no command": {func(r *orchestrator.Registry) { r.Plugins["persona-swap"] = orchestrator.Plugin{Image: "x"} }, `plugin "persona-swap"`},
		"exec, canary has no command": {func(r *orchestrator.Registry) { r.Canary = orchestrator.Plugin{} }, "canary"},
		"docker, plugin has no image": {func(r *orchestrator.Registry) { r.Runner = orchestrator.RunnerConfig{Kind: "docker", Network: "n"} }, "image"},
	} {
		if err := change(c.f); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A plugin no profile uses is not checked: it cannot be asked for.
	if err := change(func(r *orchestrator.Registry) { r.Plugins["spare"] = orchestrator.Plugin{} }); err != nil {
		t.Errorf("an unused plugin was refused: %v", err)
	}
}

// Claim: with the ecs runner, a plugin a profile uses needs a
// task_definition, and so does the canary of an app with personas.
func TestAnECSRegistryWithAPluginThatHasNoTaskDefinitionIsRefused(t *testing.T) {
	registry := func(plugin, canary orchestrator.Plugin, personas []string) orchestrator.Registry {
		return orchestrator.Registry{
			ProxyURL: "http://proxy.seamline.internal:8080",
			Runner: orchestrator.RunnerConfig{Kind: "ecs", Region: "eu-west-1", Cluster: "seamline",
				Subnets: []string{"subnet-aaa"}, SecurityGroups: []string{"sg-plugins"}, Bucket: "seamline-runs"},
			Canary:  canary,
			Plugins: map[string]orchestrator.Plugin{"fake": plugin, "spare": {}},
			Apps: map[string]orchestrator.App{"orders-api": {
				Environments: map[string]orchestrator.Environment{"staging": {BaseURL: "https://orders.example.test", Hosts: []string{"orders.example.test:443"}}},
				Personas:     personas, CanaryPath: "/whoami",
				Profiles: map[string]orchestrator.Profile{"release-fast": {Plugins: []string{"fake"}, MaxRequests: 10, MaxMinutes: 1}},
			}},
		}
	}
	task := orchestrator.Plugin{TaskDefinition: "seamline-plugin-fake"}
	// An image or a command does not make a plugin startable on ECS.
	elsewhere := orchestrator.Plugin{Image: "seamline-fake", Command: []string{"/bin/fake"}}
	if err := registry(task, task, []string{"admin"}).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		reg  orchestrator.Registry
		want string
	}{
		"plugin has no task definition": {registry(elsewhere, task, nil), `plugin "fake", in app "orders-api" profile "release-fast", needs a task_definition`},
		"canary has no task definition": {registry(task, elsewhere, []string{"admin"}), "canary"},
	} {
		if err := c.reg.Validate(); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "task_definition") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
