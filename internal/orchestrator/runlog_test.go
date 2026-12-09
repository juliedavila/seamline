package orchestrator_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// lockedBuffer is a log destination that plugins running side by side can
// write to and a test can read afterwards.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// logged gives the rig's orchestrator a JSON logger, as the service does,
// and returns where its lines go.
func (r *rig) logged() *lockedBuffer {
	out := &lockedBuffer{}
	r.orch.Log = slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return out
}

// lines reads a log back, one JSON object per line. A line that is not
// JSON fails the test: an aggregator would not be able to read it either.
func lines(t *testing.T, log *lockedBuffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("log line is not JSON: %s", raw)
		}
		out = append(out, line)
	}
	return out
}

// stages reduces a log to one word per line: the event, and what the line
// says it is about.
func stages(log []map[string]any) []string {
	var out []string
	for _, line := range log {
		s, _ := line["event"].(string)
		for _, key := range []string{"plugin", "status", "decision"} {
			if v, ok := line[key].(string); ok {
				s += " " + v
			}
		}
		if ok, isDelivery := line["ok"].(bool); isDelivery {
			s += map[bool]string{true: " ok", false: " failed"}[ok]
		}
		out = append(out, s)
	}
	return out
}

// A run can be followed from the log alone: each stage says when it starts
// and how it ended, in order, and every line names the run.
func TestARunCanBeFollowedInTheLog(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	r.withSinks(t, http.StatusOK, false)
	log := r.logged()
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	got := lines(t, log)
	want := []string{
		"plugin_started canary", "plugin_finished canary complete",
		"plugin_started persona-swap", "plugin_finished persona-swap complete",
		"plugin_started canary-after", "plugin_finished canary-after complete",
		"gate_decided fail",
		"sink_delivery ok", "sink_delivery ok",
	}
	if strings.Join(stages(got), "\n") != strings.Join(want, "\n") {
		t.Fatalf("stages logged:\n%s\nwant:\n%s", strings.Join(stages(got), "\n"), strings.Join(want, "\n"))
	}
	for _, line := range got {
		if line["run"] != rec.RunID || line["app"] != "orders-api" || line["env"] != "qa" {
			t.Errorf("line does not name the run, app and environment: %v", line)
		}
	}
	// The plugin's line carries what the record says of it, and the job ID
	// under the name the scope proxy's log uses.
	done := got[3]
	plugin := rec.Plugins[0]
	if done["job"] != plugin.JobID || done["findings"] != float64(plugin.Findings) || done["exit_code"] != float64(plugin.ExitCode) || done["level"] != "INFO" {
		t.Errorf("the plugin's line %v does not match its result %+v", done, plugin)
	}
	// A release the gate fails is the gate doing its work, not a warning.
	if gateLine := got[6]; gateLine["mode"] != gate.Enforce || gateLine["blocks_release"] != true || gateLine["level"] != "INFO" {
		t.Errorf("the gate's line: %v", gateLine)
	}
}

// A scan that cannot be trusted is a warning in the log: it is what
// someone has to look at.
func TestAnUntrustedScanIsAWarningInTheLog(t *testing.T) {
	r := newRig(t, "the-wrong-password")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	log := r.logged()
	if _, err := r.orch.Run(context.Background(), r.rel); err != nil {
		t.Fatal(err)
	}
	got := lines(t, log)
	want := []string{"plugin_started canary", "plugin_finished canary error", "gate_decided error"}
	if strings.Join(stages(got), "\n") != strings.Join(want, "\n") {
		t.Fatalf("stages logged: %v, want %v", stages(got), want)
	}
	if got[1]["level"] != "WARN" || got[2]["level"] != "WARN" {
		t.Errorf("the failed sign-in check and the gate's error should be warnings: %v", got)
	}
}

// Claim: the log holds no ticket and nothing a plugin wrote. A plugin's
// summary reaches the run record, where it is read as the plugin's word;
// a log line is read as the harness's own.
func TestTheLogHoldsNoTicketAndNothingAPluginWrote(t *testing.T) {
	const planted = "PLANTED-BY-THE-PLUGIN"
	r := newRig(t, "pw-admin-0001")
	r.script(t, "fake", `mkdir -p "$SEAMLINE_WORK/out"; echo '{"problem":"`+planted+`"}' > "$SEAMLINE_WORK/out/summary.json"; exit 1`+"\n")
	log := r.logged()
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	// The plugin's words did arrive, so their absence from the log means
	// something.
	if !strings.Contains(rec.Plugins[0].Problem, planted) {
		t.Fatalf("the plugin's problem never reached the record: %+v", rec.Plugins[0])
	}
	text := log.String()
	if strings.Contains(text, planted) {
		t.Errorf("the log repeats what the plugin wrote:\n%s", text)
	}
	if strings.Contains(text, "slt1.") {
		t.Errorf("the log holds a ticket:\n%s", text)
	}
	if got := stages(lines(t, log)); len(got) < 4 || got[3] != "plugin_finished fake error" {
		t.Fatalf("the failed plugin's line: %v", got)
	}
	if failed := lines(t, log)[3]; failed["level"] != "WARN" || failed["exit_code"] != float64(1) {
		t.Errorf("a failed plugin is a warning with its exit code: %v", failed)
	}
}

// A run that is taken back says so, and says which sink refused it.
func TestARetractedRunSaysSoInTheLog(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce, BlockSeverity: 5}) // nothing blocks: the gate would pass
	r.withSinks(t, http.StatusInternalServerError, false)
	log := r.logged()
	if _, err := r.orch.Run(context.Background(), r.rel); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(stages(lines(t, log)), "\n")
	// The first verdict goes out, the webhook refuses it, the run is taken
	// back and the sinks are told again.
	want := "gate_decided pass\nsink_delivery ok\nsink_delivery failed\nretracted\nsink_delivery ok\nsink_delivery failed"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("stages logged:\n%s\nwant them to end:\n%s", got, want)
	}
}

// The orchestrator's warnings go to the logger it was given, as JSON like
// every other line, and not to the process's default log, which writes
// plain text.
func TestWarningsGoToTheGivenLogger(t *testing.T) {
	r := newRig(t, "pw-admin-0001")
	r.withGate(t, gate.Policy{Mode: gate.Enforce})
	// A directory where the first sightings' temporary file belongs: they
	// can be read (there are none) and cannot be saved.
	if err := os.MkdirAll(filepath.Join(r.orch.StateDir, "orders-api", "qa", "flaws-first-seen.json.tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	stray := &lockedBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(stray, nil)))
	defer slog.SetDefault(old)

	log := r.logged()
	rec, err := r.orch.Run(context.Background(), r.rel)
	if err != nil {
		t.Fatal(err)
	}
	var warning map[string]any
	for _, line := range lines(t, log) {
		if line["msg"] == "first sightings could not be saved" {
			warning = line
		}
	}
	if warning == nil || warning["run"] != rec.RunID || warning["run_id"] != rec.RunID || warning["level"] != "WARN" {
		t.Fatalf("the warning is not in the given log, or does not name the run: %v\n%s", warning, log.String())
	}
	if stray.String() != "" {
		t.Errorf("the default log was written to:\n%s", stray.String())
	}

	// With no logger the run is the same and still nothing strays.
	r.orch.Log = nil
	if again, err := r.orch.Run(context.Background(), r.rel); err != nil || again.Status != orchestrator.StatusComplete {
		t.Fatalf("a run with no logger: status %s, %v", again.Status, err)
	}
	if stray.String() != "" {
		t.Errorf("with no logger, the default log was written to:\n%s", stray.String())
	}
}
