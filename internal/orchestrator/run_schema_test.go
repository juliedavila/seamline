package orchestrator_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/spec"
)

// matchesRunSchema checks a record, as JSON, against spec/run.schema.json.
func matchesRunSchema(t *testing.T, what string, raw []byte) {
	t.Helper()
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s is not JSON: %v", what, err)
	}
	if problems, err := spec.ValidateNamed("run", doc); err != nil || len(problems) > 0 {
		t.Errorf("%s does not match spec/run.schema.json: %v\n  %s", what, err, strings.Join(problems, "\n  "))
	}
}

// Claim: the run record follows its schema, exactly: as returned, and as
// written to run.json, with a gate decision, and when a run is an error.
func TestTheRunRecordMatchesItsSchema(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	if rec.SpecVersion != orchestrator.SpecVersion || rec.Gate == nil || rec.Canary == nil {
		t.Fatalf("expected a full record: spec %q gate %v canary %v", rec.SpecVersion, rec.Gate, rec.Canary)
	}
	raw, _ := json.Marshal(rec)
	matchesRunSchema(t, "the returned record", raw)
	onDisk, err := os.ReadFile(filepath.Join(r.orch.OutDir, rec.RunID, "run.json"))
	if err != nil {
		t.Fatal(err)
	}
	matchesRunSchema(t, "run.json", onDisk)

	// A run that went wrong is a record too.
	bad := newRig(t, "wrong-password")
	rec, err = bad.orch.Run(context.Background(), bad.rel)
	if err != nil || rec.Status != orchestrator.StatusError {
		t.Fatalf("expected an error record, got %v %q", err, rec.Status)
	}
	raw, _ = json.Marshal(rec)
	matchesRunSchema(t, "an error record", raw)

	// The schema is exact: a field it does not name is refused.
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["session_token"] = "abc"
	if problems, _ := spec.ValidateNamed("run", doc); len(problems) == 0 {
		t.Error("a record with an unknown field matched the schema")
	}
}

// Claim: on ECS the record names the digest of the image the plugin
// container ran, as ECS reports it, and not another container's.
func TestTheRecordNamesTheImageDigestECSReports(t *testing.T) {
	r := newECSRig(t, writeSummary+"\nexit 0\n")
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil || len(rec.Plugins) == 0 {
		t.Fatalf("run: %v %+v", err, rec)
	}
	want := "sha256:" + strings.Repeat("1", 64)
	for _, p := range rec.Plugins {
		if p.ImageDigest != want {
			t.Errorf("%s: image digest %q, want the plugin container's %q", p.Plugin, p.ImageDigest, want)
		}
	}
	raw, _ := json.Marshal(rec)
	matchesRunSchema(t, "an ECS record", raw)
}

// Claim: the docker runner reports the digest in a pinned reference, the
// local image ID for a tag, and nothing when docker cannot say; and the
// harness records only something shaped like a digest.
func TestTheDockerRunnerReportsWhatImageRan(t *testing.T) {
	dir := t.TempDir()
	id := "sha256:" + strings.Repeat("c", 64)
	fake := filepath.Join(dir, "docker")
	script := "#!/bin/sh\nif [ \"$1\" = image ]; then\n  case \"$5\" in\n    *unknown*) exit 1 ;;\n    *odd*) echo not-a-digest ;;\n    *) echo " + id + " ;;\n  esac\n  exit 0\nfi\nexit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	pinned := "sha256:" + strings.Repeat("d", 64)
	for image, want := range map[string]string{
		"registry.example.test/plugin@" + pinned: pinned,
		"plugin:local":                           id,
		"plugin:unknown":                         "",
		"plugin:odd":                             "not-a-digest",
	} {
		work := filepath.Join(dir, strings.NewReplacer(":", "-", "/", "-", "@", "-").Replace(image), "work")
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		var got string
		runner := orchestrator.DockerRunner{Network: "n", Binary: fake}
		if _, err := runner.Run(context.Background(), orchestrator.Spec{JobID: "j", Plugin: orchestrator.Plugin{Image: image},
			JobFile: filepath.Join(work, "job.json"), WorkDir: work, ProxyURL: "http://j:t@proxy:8080", ImageDigest: &got}); err != nil {
			t.Fatalf("%s: %v", image, err)
		}
		if got != want {
			t.Errorf("%s: runner reported %q, want %q", image, got, want)
		}
	}
}

// Claim: a runner's word is recorded only when it has the shape of a digest.
func TestOnlyADigestIsRecordedAsTheImageDigest(t *testing.T) {
	for reported, want := range map[string]string{
		"sha256:" + strings.Repeat("e", 64): "sha256:" + strings.Repeat("e", 64),
		"not-a-digest":                      "",
		"":                                  "",
	} {
		r := newRig(t, "pw-admin-0001")
		r.orch.Runner = says{Runner: r.orch.Runner, digest: reported}
		rec, err := r.orch.Run(context.Background(), r.rel)
		if err != nil || len(rec.Plugins) == 0 {
			t.Fatalf("run: %v", err)
		}
		if got := rec.Plugins[0].ImageDigest; got != want {
			t.Errorf("runner said %q: recorded %q, want %q", reported, got, want)
		}
	}
}

// says wraps a runner and reports a fixed image digest.
type says struct {
	orchestrator.Runner
	digest string
}

func (s says) Run(ctx context.Context, sp orchestrator.Spec) (int, error) {
	if sp.ImageDigest != nil {
		*sp.ImageDigest = s.digest
	}
	return s.Runner.Run(ctx, sp)
}
