// Gating a finished run and sending it to the sinks.

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/sink"
)

// Gate evaluates an app's gate policy against a finished run in runDir, and
// stores the run's OpenAPI document as the new baseline if its declared
// access was accepted. It returns nil when the app has no gate policy.
func (o *Orchestrator) Gate(rec Record, runDir string, app App) (*gate.Decision, error) {
	if app.Gate == nil {
		return nil, nil
	}
	if o.StateDir == "" {
		return nil, errors.New("the gate needs a state directory")
	}
	store := gate.Store{Dir: o.StateDir}
	in := gate.Input{RunStatus: rec.Status, RunProblem: rec.Problem, Personas: app.Personas}
	var err error
	if in.Findings, err = gate.ReadFindings(filepath.Join(runDir, "findings.jsonl")); err != nil {
		return nil, err
	}
	doc, err := os.ReadFile(filepath.Join(runDir, OpenAPICopy))
	switch {
	case err == nil:
		in.Document = doc
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	if in.Baseline, err = store.Baseline(rec.Release.App, rec.Release.Env); err != nil {
		return nil, err
	}
	d := gate.Evaluate(*app.Gate, in)
	if d.Intent.Accepted {
		if err := store.Accept(rec.Release.App, rec.Release.Env, in.Document); err != nil {
			return nil, err
		}
	}
	return &d, nil
}

// Event types sent to webhook and queue sinks.
const (
	EventRunFinished = "seamline.run.finished"
	// EventGateDecided is sent when a finished run is judged again, for
	// example after security approved widened access.
	EventGateDecided = "seamline.gate.decided"
)

// Event is what webhook and queue sinks receive. It is a summary with
// pointers, small enough for any queue; the findings themselves are in the
// stored files.
type Event struct {
	Type     string    `json:"type"`
	Version  string    `json:"spec_version"`
	RunID    string    `json:"run_id"`
	Release  Release   `json:"release"`
	Status   string    `json:"status"`
	Problem  string    `json:"problem,omitempty"`
	Finished time.Time `json:"finished"`
	Findings int       `json:"findings"`
	Gate     *struct {
		Decision      string      `json:"decision"`
		Mode          string      `json:"mode"`
		BlocksRelease bool        `json:"blocks_release"`
		Reasons       []string    `json:"reasons"`
		Blocking      []gate.Flaw `json:"blocking"`
		Warnings      int         `json:"warnings"`
		Suppressed    int         `json:"suppressed"`
		Widened       int         `json:"widened_access"`
	} `json:"gate,omitempty"`
	// Stored lists where the run's files were stored, such as an S3 prefix
	// holding run.json and findings.jsonl.
	Stored []string `json:"stored"`
}

// Publish sends a run to the registry's sinks and reports each outcome.
func (o *Orchestrator) Publish(ctx context.Context, rec Record, runDir, eventType string) []sink.Delivery {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	run := sink.Run{RunID: rec.RunID, App: rec.Release.App, Env: rec.Release.Env, Finished: rec.Finished,
		Files: map[string]string{
			"run.json": filepath.Join(runDir, "run.json"), "findings.jsonl": filepath.Join(runDir, "findings.jsonl"),
			"gate.json": filepath.Join(runDir, "gate.json"), OpenAPICopy: filepath.Join(runDir, OpenAPICopy),
		},
		Evidence: map[string]string{},
		Event: func(stored []string) ([]byte, error) {
			if stored == nil {
				stored = []string{}
			}
			ev := Event{Type: eventType, Version: "0.1", RunID: rec.RunID, Release: rec.Release, Status: rec.Status,
				Problem: rec.Problem, Finished: rec.Finished, Findings: rec.Findings, Stored: stored}
			if g := rec.Gate; g != nil {
				blocking := g.Blocking
				if len(blocking) > 50 {
					blocking = blocking[:50] // the full list is in the stored record
				}
				ev.Gate = &struct {
					Decision      string      `json:"decision"`
					Mode          string      `json:"mode"`
					BlocksRelease bool        `json:"blocks_release"`
					Reasons       []string    `json:"reasons"`
					Blocking      []gate.Flaw `json:"blocking"`
					Warnings      int         `json:"warnings"`
					Suppressed    int         `json:"suppressed"`
					Widened       int         `json:"widened_access"`
				}{g.Decision, g.Mode, g.BlocksRelease, g.Reasons, blocking, len(g.Warnings), len(g.Suppressed), len(g.Intent.Widened)}
			}
			return json.Marshal(ev)
		}}
	for _, p := range rec.Plugins {
		run.Evidence[p.Plugin] = filepath.Join(p.Dir, "work", "out", "evidence")
	}
	return sink.Deliver(ctx, o.Registry.Sinks, run, o.SinkOptions)
}
