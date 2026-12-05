// Gating a finished run and sending it to the sinks.

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/sink"
)

// Rejudge applies an app's gate policy to a finished run in runDir again,
// without rescanning. It writes gate.json and sends the new decision to the
// sinks. Only when every required sink has taken it does the harness
// remember anything: the first sightings, and the run's OpenAPI document as
// the new baseline if its declared access was accepted. A decision that was
// not recorded where it must be changes nothing the next scan is judged
// against. It returns a nil decision when the app has no gate policy.
func (o *Orchestrator) Rejudge(ctx context.Context, rec Record, runDir string, app App) (*gate.Decision, []sink.Delivery, error) {
	d, doc, err := o.judge(rec, runDir, app)
	if err != nil || d == nil {
		return d, nil, err
	}
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(filepath.Join(runDir, "gate.json"), append(out, '\n'), 0o644); err != nil {
		return nil, nil, err
	}
	rec.Gate = d
	var deliveries []sink.Delivery
	if len(o.Registry.Sinks) > 0 {
		deliveries = o.Publish(ctx, rec, runDir, EventGateDecided)
		if why, failed := sink.Failed(deliveries); failed {
			return d, deliveries, fmt.Errorf("the decision could not be recorded, so nothing was accepted: %s", why)
		}
	}
	store := gate.Store{Dir: o.StateDir}
	if rec.Status != StatusError {
		if err := store.Remember(rec.Release.App, rec.Release.Env, *d); err != nil {
			return d, deliveries, err
		}
	}
	if d.Intent.Accepted {
		if err := store.Accept(rec.Release.App, rec.Release.Env, doc); err != nil {
			return d, deliveries, err
		}
	}
	return d, deliveries, nil
}

// judge applies the app's gate policy and changes nothing. It also returns
// the release's OpenAPI document, for the caller to accept as the baseline
// once the run is settled.
func (o *Orchestrator) judge(rec Record, runDir string, app App) (*gate.Decision, []byte, error) {
	if app.Gate == nil {
		return nil, nil, nil
	}
	if o.StateDir == "" {
		return nil, nil, errors.New("the gate needs a state directory")
	}
	store := gate.Store{Dir: o.StateDir}
	in := gate.Input{RunStatus: rec.Status, RunProblem: rec.Problem, Personas: app.Personas, Untested: untested(rec.Plugins),
		Run: gate.Seen{RunID: rec.RunID, Commit: rec.Release.Commit, At: rec.Started.UTC().Format(time.RFC3339)}}
	var err error
	if in.Known, err = store.Known(rec.Release.App, rec.Release.Env); err != nil {
		return nil, nil, err
	}
	if in.Findings, err = gate.ReadFindings(filepath.Join(runDir, "findings.jsonl")); err != nil {
		return nil, nil, err
	}
	doc, err := os.ReadFile(filepath.Join(runDir, OpenAPICopy))
	switch {
	case err == nil:
		in.Document = doc
	case !errors.Is(err, os.ErrNotExist):
		return nil, nil, err
	}
	if in.Baseline, err = store.Baseline(rec.Release.App, rec.Release.Env); err != nil {
		return nil, nil, err
	}
	d := gate.Evaluate(*app.Gate, in)
	return &d, in.Document, nil
}

// untested names the plugins that finished and whose summary says they
// tested no operation: operations_tested is there, and is an empty list or
// zero. A plugin that does not report the field is not judged by it.
func untested(results []PluginResult) []string {
	var out []string
	for _, p := range results {
		if p.Status != StatusComplete || len(p.Summary) == 0 {
			continue
		}
		var s struct {
			Tested json.RawMessage `json:"operations_tested"`
		}
		if json.Unmarshal(p.Summary, &s) != nil || len(s.Tested) == 0 {
			continue
		}
		var list []any
		var n float64
		switch {
		case json.Unmarshal(s.Tested, &list) == nil:
			// A list that was never filled is written as null.
			if len(list) == 0 {
				out = append(out, p.Plugin)
			}
		case json.Unmarshal(s.Tested, &n) == nil && n == 0:
			out = append(out, p.Plugin)
		}
	}
	return out
}

// Event types sent to webhook and queue sinks.
const (
	EventRunFinished = "seamline.run.finished"
	// EventGateDecided is sent when a finished run is judged again, for
	// example after security approved widened access.
	EventGateDecided = "seamline.gate.decided"
)

// EventGate is the gate's decision as an event carries it: the blocking
// flaws in full, and counts of the rest.
type EventGate struct {
	Decision      string      `json:"decision"`
	Mode          string      `json:"mode"`
	BlocksRelease bool        `json:"blocks_release"`
	Reasons       []string    `json:"reasons"`
	Blocking      []gate.Flaw `json:"blocking"`
	Warnings      int         `json:"warnings"`
	Suppressed    int         `json:"suppressed"`
	Widened       int         `json:"widened_access"`
}

// Event is what webhook and queue sinks receive. It is a summary with
// pointers, small enough for any queue; the findings themselves are in the
// stored files.
type Event struct {
	Type     string     `json:"type"`
	Version  string     `json:"spec_version"`
	RunID    string     `json:"run_id"`
	Release  Release    `json:"release"`
	Status   string     `json:"status"`
	Problem  string     `json:"problem,omitempty"`
	Finished time.Time  `json:"finished"`
	Findings int        `json:"findings"`
	Gate     *EventGate `json:"gate,omitempty"`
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
			ev := Event{Type: eventType, Version: SpecVersion, RunID: rec.RunID, Release: rec.Release, Status: rec.Status,
				Problem: rec.Problem, Finished: rec.Finished, Findings: rec.Findings, Stored: stored}
			if g := rec.Gate; g != nil {
				blocking := g.Blocking
				if len(blocking) > 50 {
					blocking = blocking[:50] // the full list is in the stored record
				}
				ev.Gate = &EventGate{Decision: g.Decision, Mode: g.Mode, BlocksRelease: g.BlocksRelease, Reasons: g.Reasons,
					Blocking: blocking, Warnings: len(g.Warnings), Suppressed: len(g.Suppressed), Widened: len(g.Intent.Widened)}
			}
			return json.Marshal(ev)
		}}
	for _, p := range rec.Plugins {
		run.Evidence[p.Plugin] = filepath.Join(p.Dir, "work", "out", "evidence")
	}
	deliveries := sink.Deliver(ctx, o.Registry.Sinks, run, o.SinkOptions)
	logDeliveries(o.runLog(rec.RunID, rec.Release), eventType, deliveries)
	return deliveries
}
