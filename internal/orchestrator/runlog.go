// What the orchestrator says in the service's log while a run is in
// progress: one line as each stage starts or ends, so a run can be followed
// from the log alone.
//
// A line carries identifiers, statuses and counts, all of them the
// harness's own. It never carries a problem text, a summary or a finding:
// those can hold what a plugin wrote. It never carries the proxy address,
// which holds the job's ticket.

package orchestrator

import (
	"context"
	"log/slog"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/sink"
)

// nowhere is the logger of an orchestrator that was given none.
var nowhere = slog.New(slog.DiscardHandler)

// runLog returns the logger for one run. Every line it writes names the
// run, the app and the environment.
func (o *Orchestrator) runLog(runID string, rel Release) *slog.Logger {
	log := o.Log
	if log == nil {
		log = nowhere
	}
	return log.With("run", runID, "app", rel.App, "env", rel.Env)
}

// level is Info for a stage that went well and Warn for one that did not.
func level(ok bool) slog.Level {
	if ok {
		return slog.LevelInfo
	}
	return slog.LevelWarn
}

// logPluginFinished says how one job ended. The sign-in checks are jobs
// too, named canary and canary-after. The job ID is logged as "job", the
// name the scope proxy's log gives it.
func logPluginFinished(log *slog.Logger, res *PluginResult) {
	log.Log(context.Background(), level(res.Status == StatusComplete), "run", "event", "plugin_finished", "plugin", res.Plugin, "job", res.JobID,
		"status", res.Status, "exit_code", res.ExitCode, "findings", res.Findings)
}

// logGate says what the gate decided, or that it could not decide. Why is
// in the run record. A release that fails or needs review is the gate doing
// its work, so only a scan that cannot be trusted is a warning.
func logGate(log *slog.Logger, d *gate.Decision, err error) {
	switch {
	case err != nil:
		log.Warn("run", "event", "gate_not_evaluated")
	case d != nil:
		log.Log(context.Background(), level(d.Decision != gate.Error), "run", "event", "gate_decided", "decision", d.Decision, "mode", d.Mode,
			"blocks_release", d.BlocksRelease)
	}
}

// logDeliveries says, sink by sink, whether the run was recorded there.
func logDeliveries(log *slog.Logger, eventType string, deliveries []sink.Delivery) {
	for _, d := range deliveries {
		log.Log(context.Background(), level(d.OK), "run", "event", "sink_delivery", "type", eventType, "sink", d.Sink, "ok", d.OK, "optional", d.Optional)
	}
}
