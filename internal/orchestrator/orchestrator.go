// Package orchestrator turns a release into a scan run: it issues a job and
// a signed ticket for each plugin, runs the plugins, checks what they
// produced and writes one record of the run.
//
// What a run may touch is decided here, from the harness's own registry.
// The release names an app, a version and an environment; it cannot name a
// target, a persona, a plugin or a budget.
package orchestrator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/juliedavila/seamline/internal/envname"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/sink"
)

// Release is what a pipeline says about what it just deployed.
type Release struct {
	App     string `json:"app"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Env     string `json:"env"`
	Profile string `json:"profile"`
	// OpenAPIFile is the app's OpenAPI document, checked out from the
	// repository at the released commit.
	OpenAPIFile string `json:"-"`
	// OpenAPIFrom says who supplied the document: "harness" when the
	// harness read it from the repository at the commit, "pipeline" when
	// the pipeline sent it.
	OpenAPIFrom string `json:"openapi_from,omitempty"`
	// ReleaseID is the release's ID in the organization's release record
	// system, when the harness looked the release up there.
	ReleaseID string `json:"release_id,omitempty"`
	// RunID presets the run's ID. Empty means a new one.
	RunID string `json:"-"`
	// RequestedBy records which pipeline asked for the run, from its
	// verified workload token.
	RequestedBy map[string]string `json:"requested_by,omitempty"`
}

var runIDPattern = regexp.MustCompile(`^r[0-9]{8}t[0-9]{6}-[0-9a-f]{12}$`)

// ValidRunID reports whether s has the shape of a run ID. Run IDs name
// directories, so anything else is refused.
func ValidRunID(s string) bool { return runIDPattern.MatchString(s) }

// NewRunID returns a fresh run ID.
func NewRunID() (string, error) {
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	return "r" + time.Now().UTC().Format("20060102t150405") + "-" + hex.EncodeToString(suffix), nil
}

// Run statuses. Findings do not change the status: it says whether the scan
// itself can be trusted, which a release gate needs to know first.
const (
	StatusComplete = "complete"
	StatusPartial  = "partial"
	StatusError    = "error"
	// StatusRunning is on disk from the moment a run starts until it is
	// judged. A record still saying so after the harness has restarted is
	// a run that was cut off.
	StatusRunning = "running"
)

// PluginResult is what one plugin's job came to.
type PluginResult struct {
	Plugin   string          `json:"plugin"`
	JobID    string          `json:"job_id"`
	Status   string          `json:"status"`
	ExitCode int             `json:"exit_code"`
	Findings int             `json:"findings"`
	Problem  string          `json:"problem,omitempty"`
	Summary  json.RawMessage `json:"summary,omitempty"`
	Dir      string          `json:"dir"`
	// Image and TaskDefinition say what ran, as the registry named it.
	// Deployed by digest, they identify the plugin build exactly.
	Image          string `json:"image,omitempty"`
	TaskDefinition string `json:"task_definition,omitempty"`
	// ImageDigest is the sha256 digest of the plugin image that ran, as
	// the runner learned it: the digest in the image reference or the one
	// the container platform reports. For a docker image that was built
	// locally and never pushed it is the image ID. Empty when the runner
	// could not learn it, and for the exec runner, which runs no image.
	ImageDigest string `json:"image_digest,omitempty"`
}

// Record is the account of one run.
type Record struct {
	// SpecVersion is the version of the spec the record follows
	// (spec/run.schema.json).
	SpecVersion string `json:"spec_version"`
	RunID       string `json:"run_id"`
	// Harness is the version of the harness that ran the scan, so that
	// when a detection flaw is fixed the passes it affected can be listed.
	Harness  string        `json:"harness_version,omitempty"`
	Release  Release       `json:"release"`
	Status   string        `json:"status"`
	Problem  string        `json:"problem,omitempty"`
	Started  time.Time     `json:"started"`
	Finished time.Time     `json:"finished"`
	Canary   *PluginResult `json:"canary,omitempty"`
	// CanaryAfter is the same sign-in check, run again once the plugins
	// have finished.
	CanaryAfter *PluginResult  `json:"canary_after,omitempty"`
	Plugins     []PluginResult `json:"plugins"`
	Findings    int            `json:"findings"`
	// FindingsFile holds every valid finding from every plugin.
	FindingsFile string `json:"findings_file"`
	// Gate is the release decision, when the app has a gate policy.
	Gate *gate.Decision `json:"gate,omitempty"`
	// Deliveries says, per sink, whether the run was recorded there.
	Deliveries []sink.Delivery `json:"deliveries,omitempty"`
	// Corrections says, per sink, whether it was told again after the run
	// became an error once its first verdict had gone out.
	Corrections []sink.Delivery `json:"corrections,omitempty"`
}

// Spec is what a Runner needs to start one plugin.
type Spec struct {
	JobID   string
	Plugin  Plugin
	JobFile string // host path of job.json
	WorkDir string // host path of the plugin's writable directory
	OpenAPI string // host path of the OpenAPI document, or ""
	// ProxyURL carries the job ID and ticket. It is the only credential a
	// plugin is given, and it is not written to disk.
	ProxyURL string
	Env      map[string]string // extra environment for the plugin
	Timeout  time.Duration
	// ImageDigest, when set, is where a runner writes the digest of the
	// image it ran, if it learns it.
	ImageDigest *string
}

// Paths says where a plugin sees its files.
type Paths struct{ JobFile, WorkDir, OpenAPI string }

// Runner starts plugins.
type Runner interface {
	// Paths maps host paths to the paths the plugin will see.
	Paths(s Spec) Paths
	// Run starts the plugin, waits for it, and returns its exit code. An
	// error means the plugin could not be run or was stopped.
	Run(ctx context.Context, s Spec) (int, error)
}

// Orchestrator runs scans.
type Orchestrator struct {
	Registry Registry
	Key      ed25519.PrivateKey
	Runner   Runner
	// OutDir is where run directories are created.
	OutDir string
	// StateDir holds what the harness remembers between runs: the last
	// accepted OpenAPI document per app and environment.
	StateDir string
	// Log is where the orchestrator says what stage a run has reached. Nil
	// means nowhere.
	Log *slog.Logger
	// SinkOptions replaces the outside world for sinks, in tests.
	SinkOptions sink.Options
}

// OpenAPICopy is the name of the release's OpenAPI document inside a run
// directory. The gate judges this copy, so a later re-evaluation sees
// exactly what the run saw.
const OpenAPICopy = "openapi.json"

var safeName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// Run scans one release and returns the record, which is also written to
// run.json in the run directory. The error is non-nil only when the run
// could not start (nothing is on disk for it); a run that started and went wrong is a Record with
// StatusError.
func (o *Orchestrator) Run(ctx context.Context, rel Release) (Record, error) {
	rec := Record{SpecVersion: SpecVersion, Release: rel, Plugins: []PluginResult{}}
	rel, app, env, profile, err := o.admit(rel)
	rec.Release.Profile = rel.Profile
	if err != nil {
		return rec, err
	}

	runDir, err := o.openRun(&rec, rel)
	if err != nil {
		return rec, err
	}
	// From here the run has started. Whatever goes wrong is recorded as an
	// error and sent out like any other ending; it is not handed back as a
	// bare error with the record on disk still saying "running".
	abandon := func(err error) (Record, error) {
		rec.MarkError(err.Error())
		return o.finish(rec, runDir, app)
	}
	all, err := os.Create(rec.FindingsFile)
	if err != nil {
		return abandon(err)
	}
	defer all.Close()

	if err := copyOpenAPI(rel, runDir); err != nil {
		return abandon(err)
	}

	j := jobParams{rel: rel, app: app, env: env, runDir: runDir, runID: rec.RunID}

	// Sign-in check first. If a persona cannot sign in, the attack plugins
	// would run unauthenticated and report nothing, which looks like a pass.
	if len(app.Personas) > 0 {
		res := o.signInCheck(ctx, j, "canary")
		rec.Canary = &res
		if res.Status != StatusComplete {
			rec.Status = StatusError
			rec.Problem = "sign-in check failed, so no plugin was run: " + res.Problem
			markStopped(ctx, &rec)
			return o.finish(rec, runDir, app)
		}
	}

	results, err := o.runPlugins(ctx, j, profile, all)
	if err != nil {
		return abandon(err)
	}
	rec.add(profile.Plugins, results)
	// Sign-in check again. A session that expired, was revoked or was
	// logged out part-way leaves the later requests unauthenticated, and a
	// plugin that then finds nothing has not shown there is nothing to find.
	if len(app.Personas) > 0 && rec.Status != StatusError {
		res := o.signInCheck(ctx, j, "canary-after")
		rec.CanaryAfter = &res
		if res.Status != StatusComplete {
			rec.Status = StatusError
			rec.Problem = "the personas could no longer sign in once the plugins had run, so what the plugins found cannot be trusted: " + res.Problem
		}
	}
	markStopped(ctx, &rec)
	return o.finish(rec, runDir, app)
}

// openRun gives the run its ID and its directory, writes a first record
// that says "running", and names the findings file.
func (o *Orchestrator) openRun(rec *Record, rel Release) (string, error) {
	rec.Started = time.Now().UTC()
	rec.Harness = HarnessVersion()
	rec.RunID = rel.RunID
	if rec.RunID == "" {
		id, err := NewRunID()
		if err != nil {
			return "", err
		}
		rec.RunID = id
	} else if !runIDPattern.MatchString(rec.RunID) {
		return "", errors.New("run ID is malformed")
	}
	outAbs, err := filepath.Abs(o.OutDir)
	if err != nil {
		return "", err
	}
	runDir := filepath.Join(outAbs, rec.RunID)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return "", err
	}
	// The run exists on disk from now on, so a restart cannot lose it.
	started := *rec
	started.Status = StatusRunning
	if err := writeRecord(started, runDir); err != nil {
		return "", err
	}
	rec.FindingsFile = filepath.Join(runDir, "findings.jsonl")
	return runDir, nil
}

// copyOpenAPI copies the release's OpenAPI document, if it has one, into
// the run directory.
func copyOpenAPI(rel Release, runDir string) error {
	if rel.OpenAPIFile == "" {
		return nil
	}
	doc, err := os.ReadFile(rel.OpenAPIFile)
	if err != nil {
		return fmt.Errorf("the OpenAPI document could not be read: %w", err)
	}
	return os.WriteFile(filepath.Join(runDir, OpenAPICopy), doc, 0o644)
}

// signInCheck runs the canary plugin under the given job name, to see
// whether every persona can sign in.
func (o *Orchestrator) signInCheck(ctx context.Context, j jobParams, name string) PluginResult {
	return o.runJob(ctx, j, pluginJob{
		name: name, plugin: o.Registry.Canary, maxRequests: int64(len(j.app.Personas) + 3), maxMinutes: 1,
		env: map[string]string{"SEAMLINE_CANARY_PATH": j.app.CanaryPath}, readOnly: true,
	})
}

// admit checks a release against the registry before anything is written
// for it, and fills in what the release left to the registry. Nothing here
// touches the disk except to look for the OpenAPI document.
func (o *Orchestrator) admit(rel Release) (Release, App, Environment, Profile, error) {
	refuse := func(err error) (Release, App, Environment, Profile, error) {
		return rel, App{}, Environment{}, Profile{}, err
	}
	app, ok := o.Registry.Apps[rel.App]
	if !ok {
		return refuse(fmt.Errorf("app %q is not in the registry", rel.App))
	}
	if envname.Production(rel.Env) {
		return refuse(errors.New("seamline does not scan production"))
	}
	env, ok := app.Environments[rel.Env]
	if !ok {
		return refuse(fmt.Errorf("app %q has no environment %q in the registry", rel.App, rel.Env))
	}
	if rel.Profile == "" {
		rel.Profile = DefaultProfile
	}
	profile, ok := app.Profiles[rel.Profile]
	if !ok {
		return refuse(fmt.Errorf("app %q has no profile %q in the registry", rel.App, rel.Profile))
	}
	if rel.Version == "" || len(rel.Commit) < 7 {
		return refuse(errors.New("a release needs a version and a commit of at least 7 characters"))
	}
	if rel.OpenAPIFile != "" {
		abs, err := filepath.Abs(rel.OpenAPIFile)
		if err != nil {
			return refuse(err)
		}
		if st, err := os.Stat(abs); err != nil || st.IsDir() {
			return refuse(fmt.Errorf("OpenAPI document %s is not a readable file", rel.OpenAPIFile))
		}
		rel.OpenAPIFile = abs
	}
	if len(o.Key) != ed25519.PrivateKeySize {
		return refuse(errors.New("no ticket signing key"))
	}
	return rel, app, env, profile, nil
}

// add records the plugins' results, in the profile's order. The run is as
// good as its worst plugin: one error makes it an error, and otherwise one
// partial result makes it partial.
func (rec *Record) add(names []string, results []PluginResult) {
	rec.Status = StatusComplete
	for i, res := range results {
		rec.Plugins = append(rec.Plugins, res)
		rec.Findings += res.Findings
		switch {
		case res.Status == StatusError:
			rec.Status = StatusError
			if rec.Problem == "" {
				rec.Problem = fmt.Sprintf("plugin %s: %s", names[i], res.Problem)
			}
		case res.Status == StatusPartial && rec.Status == StatusComplete:
			rec.Status = StatusPartial
		}
	}
}

// runPlugins runs the profile's plugins, up to profile.Parallel at a time,
// and returns their results in the order the profile lists them. Each
// plugin's findings are kept apart while it runs and joined in that same
// order afterwards, so the record and the findings file read the same
// however the plugins overlapped.
func (o *Orchestrator) runPlugins(ctx context.Context, j jobParams, profile Profile, all *os.File) ([]PluginResult, error) {
	limit := profile.Parallel
	if limit < 1 {
		limit = 1
	}
	results := make([]PluginResult, len(profile.Plugins))
	parts := make([]*os.File, len(profile.Plugins))
	defer func() {
		for _, part := range parts {
			if part != nil {
				part.Close()
				os.Remove(part.Name())
			}
		}
	}()
	for i := range profile.Plugins {
		part, err := os.CreateTemp(j.runDir, ".findings-*")
		if err != nil {
			return nil, err
		}
		parts[i] = part
	}
	slots := make(chan struct{}, limit)
	var wg sync.WaitGroup
	// A panic in a plugin's goroutine would end the process, past whatever
	// the caller does to turn a failed run into an error. It is carried
	// back and raised again here, on the caller's own goroutine.
	var panicked any
	var once sync.Once
	for i, name := range profile.Plugins {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer func() {
				if p := recover(); p != nil {
					once.Do(func() { panicked = p })
				}
			}()
			results[i] = o.runJob(ctx, j, pluginJob{
				name: name, plugin: o.Registry.Plugins[name],
				maxRequests: profile.MaxRequests, maxMinutes: profile.MaxMinutes, findings: parts[i],
			})
		}()
	}
	wg.Wait()
	if panicked != nil {
		panic(panicked)
	}
	for _, part := range parts {
		if _, err := part.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		if _, err := io.Copy(all, part); err != nil {
			return nil, err
		}
	}
	return results, nil
}

// MarkError makes a run an error and takes its gate decision with it. A
// record must never say error in one field and pass in another: whoever
// reads only the decision would let the release through.
func (r *Record) MarkError(problem string) {
	r.Status, r.Problem = StatusError, problem
	if r.Gate != nil {
		r.Gate.Decision = gate.Error
		r.Gate.Reasons = append(r.Gate.Reasons, problem)
		r.Gate.BlocksRelease = r.Gate.Mode == gate.Enforce
		r.Gate.Intent.Accepted = false
	}
}

// finish judges the run, records it and sends it out. A later step can
// still turn the run into an error, and every copy already written or sent
// is then corrected, so no stored record or event is left saying pass.
func (o *Orchestrator) finish(rec Record, runDir string, app App) (Record, error) {
	rec.Finished = time.Now().UTC()
	d, doc, err := o.judge(rec, runDir, app)
	logGate(o.runLog(rec.RunID, rec.Release), d, err)
	if err != nil {
		// A gate that cannot decide is an error, not a pass.
		rec.Status = StatusError
		if rec.Problem == "" {
			rec.Problem = "the gate could not be evaluated: " + err.Error()
		}
	}
	rec.Gate = d
	ctx := context.WithoutCancel(context.Background())
	if err := writeRecord(rec, runDir); err != nil {
		rec.MarkError("the run record could not be written: " + err.Error())
		return rec, err
	}
	if len(o.Registry.Sinks) > 0 {
		rec.Deliveries = o.Publish(ctx, rec, runDir, EventRunFinished)
		if why, failed := sink.Failed(rec.Deliveries); failed {
			// A result that was not recorded where it must be is not a
			// result anyone can rely on. The run is an error, whatever it found.
			return o.retract(ctx, rec, runDir, "the run could not be recorded: "+why)
		}
	}
	o.rememberFirstSightings(rec, d)
	// The baseline moves last, and only for a run that is still good.
	if d != nil && d.Intent.Accepted && rec.Status != StatusError {
		if err := (gate.Store{Dir: o.StateDir}).Accept(rec.Release.App, rec.Release.Env, doc); err != nil {
			return o.retract(ctx, rec, runDir, "the accepted OpenAPI document could not be saved as the baseline: "+err.Error())
		}
	}
	if len(o.Registry.Sinks) == 0 {
		return rec, nil
	}
	if err := writeRecord(rec, runDir); err != nil {
		rec.MarkError("the run record could not be written: " + err.Error())
		return rec, err
	}
	return rec, nil
}

// retract rewrites the record as an error and tells every sink again.
func (o *Orchestrator) retract(ctx context.Context, rec Record, runDir, problem string) (Record, error) {
	rec.MarkError(problem)
	log := o.runLog(rec.RunID, rec.Release)
	log.Warn("run", "event", "retracted")
	if err := writeRecord(rec, runDir); err != nil {
		return rec, err
	}
	if len(o.Registry.Sinks) > 0 {
		// Best effort: a sink that took the first verdict gets the
		// corrected one, and stored files are overwritten.
		rec.Corrections = o.Publish(ctx, rec, runDir, EventRunFinished)
		if err := writeRecord(rec, runDir); err != nil {
			log.Warn("run", "event", "record not rewritten after corrections", "error", err.Error())
		}
	}
	return rec, nil
}

// rememberFirstSightings keeps the first sightings of any run whose findings
// were judged: a flaw is known from the run that found it, pass or fail. A
// failure to save them costs the next run its "new" markers and nothing else.
func (o *Orchestrator) rememberFirstSightings(rec Record, d *gate.Decision) {
	if d != nil && rec.Status != StatusError {
		if err := (gate.Store{Dir: o.StateDir}).Remember(rec.Release.App, rec.Release.Env, *d); err != nil {
			o.runLog(rec.RunID, rec.Release).Warn("first sightings could not be saved", "run_id", rec.RunID, "err", err.Error())
		}
	}
}

// writeRecord writes the record to run.json in the run directory.
func writeRecord(rec Record, runDir string) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(runDir, "run.json"), append(data, '\n'), 0o644)
}

// buildVersion and buildRevision are set by the linker when an image is
// built (-ldflags "-X ..."). An image build has no Git checkout to read,
// so without them a released harness would not know its own version.
var buildVersion, buildRevision string

// HarnessVersion is the version this binary was built from, with the
// commit when the build recorded one. "unknown" when neither is available.
func HarnessVersion() string {
	return harnessVersion(buildVersion, buildRevision)
}

func harnessVersion(stamped, revision string) string {
	if stamped != "" {
		if len(revision) >= 12 {
			return stamped + "+" + revision[:12]
		}
		return stamped
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	version := info.Main.Version
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 12 {
			if version == "" || version == "(devel)" {
				return s.Value[:12]
			}
			if !strings.Contains(version, s.Value[:12]) {
				return version + "+" + s.Value[:12]
			}
		}
	}
	if version == "" || version == "(devel)" {
		return "unknown"
	}
	return version
}

// Stopped is the cause given to a run's context when someone asks for that
// one run to end. A run that ends early for this reason is an error, and
// its record says who asked.
type Stopped struct {
	// By names the caller, as its workload token did.
	By string
}

func (s *Stopped) Error() string {
	if s.By == "" {
		return "the scan was stopped on request before it finished"
	}
	return "the scan was stopped on request by " + s.By + " before it finished"
}

// markStopped names the request as the problem of a run it cut short. A
// request that arrived after the work was done changes nothing.
func markStopped(ctx context.Context, rec *Record) {
	var stopped *Stopped
	if rec.Status == StatusError && errors.As(context.Cause(ctx), &stopped) {
		rec.Problem = stopped.Error()
	}
}

// Interrupted is the problem recorded for a run the harness did not finish.
const Interrupted = "the harness stopped while this run was in progress, so the scan did not complete"

// RecoverInterrupted finds runs that were cut off, for example by a restart,
// records each as an error and tells the sinks. Call it once at startup,
// before any new run. It returns the IDs of the runs it closed.
func (o *Orchestrator) RecoverInterrupted(ctx context.Context) ([]string, error) {
	entries, err := os.ReadDir(o.OutDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var closed []string
	for _, e := range entries {
		if !e.IsDir() || !ValidRunID(e.Name()) {
			continue
		}
		runDir := filepath.Join(o.OutDir, e.Name())
		raw, err := os.ReadFile(filepath.Join(runDir, "run.json"))
		var rec Record
		if err != nil || json.Unmarshal(raw, &rec) != nil || rec.Status != StatusRunning {
			continue
		}
		rec.Finished = time.Now().UTC()
		rec.MarkError(Interrupted)
		if err := writeRecord(rec, runDir); err != nil {
			return closed, err
		}
		if len(o.Registry.Sinks) > 0 {
			rec.Deliveries = o.Publish(ctx, rec, runDir, EventRunFinished)
			if err := writeRecord(rec, runDir); err != nil {
				o.runLog(rec.RunID, rec.Release).Warn("run", "event", "record not rewritten after delivery", "error", err.Error())
			}
		}
		closed = append(closed, rec.RunID)
	}
	return closed, nil
}
