package orchestrator_test

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"testing"

	"github.com/juliedavila/seamline/internal/orchestrator"
)

// jobReader wraps a runner and keeps the persona_identities of each job
// file it is handed.
type jobReader struct {
	orchestrator.Runner
	mu   sync.Mutex
	seen []map[string]string
}

func (j *jobReader) Run(ctx context.Context, s orchestrator.Spec) (int, error) {
	var job struct {
		PersonaIdentities map[string]string `json:"persona_identities"`
	}
	if raw, err := os.ReadFile(s.JobFile); err == nil {
		_ = json.Unmarshal(raw, &job)
	}
	j.mu.Lock()
	j.seen = append(j.seen, job.PersonaIdentities)
	j.mu.Unlock()
	return j.Runner.Run(ctx, s)
}

// Claim: who each persona is to the app comes from the registry, reaches
// every plugin in its job, and is left out when the registry has none.
func TestPersonaIdentitiesReachThePluginFromTheRegistry(t *testing.T) {
	run := func(identities map[string]string) []map[string]string {
		r := newRig(t, "pw-admin-0001")
		app := r.orch.Registry.Apps["orders-api"]
		app.PersonaIdentities = identities
		r.orch.Registry.Apps["orders-api"] = app
		reader := &jobReader{Runner: r.orch.Runner}
		r.orch.Runner = reader
		if _, err := r.orch.Run(context.Background(), r.rel); err != nil {
			t.Fatal(err)
		}
		return reader.seen
	}
	want := map[string]string{"customer_basic": "alice", "customer_other": "bob"}
	seen := run(want)
	if len(seen) == 0 {
		t.Fatal("no plugin ran")
	}
	for _, got := range seen {
		if len(got) != 2 || got["customer_basic"] != "alice" || got["customer_other"] != "bob" {
			t.Fatalf("a job carried %v, want %v", got, want)
		}
	}
	for _, got := range run(nil) {
		if got != nil {
			t.Fatalf("a job carried identities the registry never gave: %v", got)
		}
	}
}

// Claim: the registry refuses identities it cannot use.
func TestPersonaIdentitiesAreValidated(t *testing.T) {
	check := func(identities map[string]string) error {
		r := newRig(t, "pw-admin-0001")
		app := r.orch.Registry.Apps["orders-api"]
		app.PersonaIdentities = identities
		r.orch.Registry.Apps["orders-api"] = app
		return r.orch.Registry.Validate()
	}
	if err := check(map[string]string{"customer_basic": "alice", "admin": "root"}); err != nil {
		t.Errorf("valid identities were refused: %v", err)
	}
	for name, identities := range map[string]map[string]string{
		"a persona the app does not list": {"stranger": "eve"},
		"an empty identity":               {"customer_basic": ""},
		"two personas with one identity":  {"customer_basic": "alice", "customer_other": "alice"},
	} {
		if err := check(identities); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
