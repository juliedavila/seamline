// Package orchestrator turns a release into a scan run: it issues a job and
// a signed ticket for each plugin, runs the plugins, checks what they
// produced and writes one record of the run.
//
// What a run may touch is decided here, from the harness's own registry.
// The release names an app, a version and an environment; it cannot name a
// target, a persona, a plugin or a budget.
package orchestrator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/juliedavila/seamline/internal/configsrc"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/sink"
	"github.com/juliedavila/seamline/internal/spec"
	"github.com/juliedavila/seamline/internal/ticket"
)

// Plugin is one entry in the registry's plugin catalogue.
type Plugin struct {
	// Image is the container image, for the docker runner.
	Image string `json:"image,omitempty"`
	// Command is the program to start, for the exec runner.
	Command []string `json:"command,omitempty"`
	// TaskDefinition is the ECS task definition (family or ARN), for the
	// ecs runner.
	TaskDefinition string `json:"task_definition,omitempty"`
	// ReadOnly plugins get a ticket that allows only GET, HEAD and OPTIONS,
	// whatever the app's own method list says.
	ReadOnly bool `json:"read_only,omitempty"`
	// Services are proxy services the plugin needs, such as "model" for an
	// agent plugin, and ServiceRequests is its budget for calling them. A
	// plugin gets a service only for apps that allow it.
	Services        []string `json:"services,omitempty"`
	ServiceRequests int64    `json:"service_requests,omitempty"`
	// Env is extra, non-secret configuration for the plugin, such as which
	// model to use. Secrets never go here: a plugin holds none.
	Env map[string]string `json:"env,omitempty"`
}

// Environment is one deployed, pre-production copy of an app.
type Environment struct {
	BaseURL string `json:"base_url"`
	// Hosts are the host:port targets a job may reach. The scope proxy has
	// its own list and refuses a ticket that goes beyond it.
	Hosts []string `json:"hosts"`
}

// Profile says which plugins run and how much they may do.
type Profile struct {
	Plugins     []string `json:"plugins"`
	MaxRequests int64    `json:"max_requests"`
	MaxMinutes  int      `json:"max_minutes"`
}

// App is everything the harness knows about one application.
type App struct {
	Environments map[string]Environment `json:"environments"`
	Personas     []string               `json:"personas,omitempty"`
	// CanaryPath is an endpoint that answers 2xx only to a signed-in caller.
	// Required when the app has personas.
	CanaryPath string             `json:"canary_path,omitempty"`
	Methods    []string           `json:"methods,omitempty"`
	DenyPaths  []string           `json:"deny_paths,omitempty"`
	Profiles   map[string]Profile `json:"profiles"`
	// AllowServices lists the proxy services plugins may use while scanning
	// this app. Listing "model" is the decision that an AI agent may see
	// this app's (redacted) responses.
	AllowServices []string `json:"allow_services,omitempty"`
	// Gate is the release gate policy. Without one a run reports findings
	// and decides nothing.
	Gate *gate.Policy `json:"gate,omitempty"`
	// Pipeline is the pipeline allowed to request scans of this app through
	// the harness service. Without one the service refuses the app.
	Pipeline *Pipeline `json:"pipeline,omitempty"`
}

// RunnerConfig says how plugins are started.
type RunnerConfig struct {
	Kind string `json:"kind"` // "docker", "ecs" or "exec"
	// Network is the Docker network plugins are attached to: the sandbox
	// network, whose only neighbour is the scope proxy.
	Network string `json:"network,omitempty"`

	// The rest is for the ecs runner.
	Region  string `json:"region,omitempty"`
	Cluster string `json:"cluster,omitempty"`
	// Subnets and SecurityGroups place plugin tasks in the sandbox: private
	// subnets, and a security group whose only ways out are the scope proxy
	// and S3.
	Subnets        []string `json:"subnets,omitempty"`
	SecurityGroups []string `json:"security_groups,omitempty"`
	// Bucket holds job files and plugin output in transit; Prefix is an
	// optional key prefix.
	Bucket string `json:"bucket,omitempty"`
	Prefix string `json:"prefix,omitempty"`
}

// Registry is the harness-owned source of truth for a run. It is never read
// from the repository being scanned.
type Registry struct {
	// ProxyURL is the scope proxy's address as plugins see it.
	ProxyURL string            `json:"proxy_url"`
	Runner   RunnerConfig      `json:"runner"`
	Canary   Plugin            `json:"canary"`
	Plugins  map[string]Plugin `json:"plugins"`
	Apps     map[string]App    `json:"apps"`
	// Sinks are where finished runs are sent: a bucket, a webhook, a queue.
	Sinks []sink.Config `json:"sinks,omitempty"`
}

// LoadRegistry reads and validates a registry file.
func LoadRegistry(file string) (Registry, error) {
	var r Registry
	b, err := configsrc.Read(file)
	if err != nil {
		return r, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("parse %s: %w", file, err)
	}
	return r, r.Validate()
}

func production(env string) bool {
	switch strings.ToLower(env) {
	case "prod", "production", "live":
		return true
	}
	return false
}

// Validate reports the first problem in the registry.
func (r Registry) Validate() error {
	u, err := url.Parse(r.ProxyURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return errors.New("registry: proxy_url must be an http(s) URL without credentials")
	}
	if r.Runner.Kind != "docker" && r.Runner.Kind != "exec" && r.Runner.Kind != "ecs" {
		return errors.New(`registry: runner.kind must be "docker", "ecs" or "exec"`)
	}
	if c := r.Runner; c.Kind == "ecs" && (c.Region == "" || c.Cluster == "" || c.Bucket == "" || len(c.Subnets) == 0 || len(c.SecurityGroups) == 0) {
		return errors.New("registry: the ecs runner needs region, cluster, bucket, subnets and security_groups")
	}
	if r.Runner.Kind == "docker" && r.Runner.Network == "" {
		return errors.New("registry: the docker runner needs the sandbox network's name")
	}
	if len(r.Apps) == 0 {
		return errors.New("registry: at least one app is required")
	}
	for _, s := range r.Sinks {
		if err := s.Validate(); err != nil {
			return fmt.Errorf("registry: %w", err)
		}
	}
	for name, p := range r.Plugins {
		if len(p.Services) > 0 && p.ServiceRequests <= 0 {
			return fmt.Errorf("registry: plugin %q uses services, so it needs service_requests", name)
		}
		for key := range p.Env {
			if strings.HasPrefix(key, "SEAMLINE_PROXY") || key == "SEAMLINE_JOB" || key == "SEAMLINE_WORK" {
				return fmt.Errorf("registry: plugin %q may not set %s", name, key)
			}
		}
	}
	for name, app := range r.Apps {
		if len(app.Environments) == 0 || len(app.Profiles) == 0 {
			return fmt.Errorf("registry: app %q needs environments and profiles", name)
		}
		for envName, env := range app.Environments {
			if production(envName) {
				return fmt.Errorf("registry: app %q lists a production environment; Seamline scans pre-production only", name)
			}
			if !strings.HasPrefix(env.BaseURL, "http://") && !strings.HasPrefix(env.BaseURL, "https://") {
				return fmt.Errorf("registry: app %q environment %q needs a base_url", name, envName)
			}
			if len(env.Hosts) == 0 {
				return fmt.Errorf("registry: app %q environment %q needs hosts", name, envName)
			}
		}
		if app.Pipeline != nil {
			if err := app.Pipeline.validate(); err != nil {
				return fmt.Errorf("registry: app %q: %w", name, err)
			}
		}
		if app.Gate != nil {
			if err := app.Gate.Validate(); err != nil {
				return fmt.Errorf("registry: app %q: %w", name, err)
			}
		}
		if len(app.Personas) > 0 && !strings.HasPrefix(app.CanaryPath, "/") {
			return fmt.Errorf("registry: app %q has personas, so it needs a canary_path", name)
		}
		for pname, p := range app.Profiles {
			if len(p.Plugins) == 0 || p.MaxRequests <= 0 || p.MaxMinutes <= 0 {
				return fmt.Errorf("registry: app %q profile %q needs plugins, max_requests and max_minutes", name, pname)
			}
			for _, plugin := range p.Plugins {
				def, ok := r.Plugins[plugin]
				if !ok {
					return fmt.Errorf("registry: app %q profile %q names unknown plugin %q", name, pname, plugin)
				}
				for _, svc := range def.Services {
					allowed := false
					for _, a := range app.AllowServices {
						allowed = allowed || a == svc
					}
					if !allowed {
						return fmt.Errorf("registry: app %q profile %q runs plugin %q, which needs the %q service the app does not allow", name, pname, plugin, svc)
					}
				}
			}
		}
	}
	return nil
}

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
	// RunID presets the run's ID. Empty means a new one.
	RunID string `json:"-"`
	// RequestedBy records which pipeline asked for the run, from its
	// verified workload token.
	RequestedBy map[string]string `json:"requested_by,omitempty"`
}

// Pipeline binds an app to the one pipeline allowed to request its scans.
// The harness verifies the pipeline's workload token and compares its
// claims with Match; nothing the pipeline merely says about itself counts.
type Pipeline struct {
	// Issuer is the OIDC issuer of the pipeline's workload tokens, for
	// example https://token.actions.githubusercontent.com.
	Issuer string `json:"issuer"`
	// Audience is the audience the token must be issued for: this harness.
	Audience string `json:"audience"`
	// Match lists, per claim, the values that are accepted. Every claim
	// listed must match. Bind to identifiers that cannot be renamed or
	// reused, such as GitHub's repository_id, never to a name alone.
	Match map[string][]string `json:"match"`
	// CommitClaim names the claim holding the commit the pipeline runs at.
	// The release's commit must equal it. Default "sha".
	CommitClaim string `json:"commit_claim,omitempty"`
}

// GitHubIssuer is the issuer of GitHub Actions workload tokens.
const GitHubIssuer = "https://token.actions.githubusercontent.com"

func (p Pipeline) validate() error {
	if !strings.HasPrefix(p.Issuer, "https://") && !strings.HasPrefix(p.Issuer, "http://") {
		return errors.New("pipeline needs an issuer URL")
	}
	if p.Audience == "" {
		return errors.New("pipeline needs an audience, so a token minted for another service is refused")
	}
	if len(p.Match) == 0 {
		return errors.New("pipeline needs at least one claim to match")
	}
	for claim, values := range p.Match {
		if len(values) == 0 {
			return fmt.Errorf("pipeline claim %q lists no accepted values", claim)
		}
	}
	if p.Issuer == GitHubIssuer {
		// A repository name can be renamed or re-registered by someone
		// else; its numeric ID cannot.
		if len(p.Match["repository_id"]) == 0 {
			return errors.New("a GitHub pipeline must match on repository_id")
		}
		if len(p.Match["ref"]) == 0 && len(p.Match["environment"]) == 0 {
			return errors.New("a GitHub pipeline must match on ref or environment, or any branch and any pull request could request a scan")
		}
	}
	return nil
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
}

// Record is the account of one run.
type Record struct {
	RunID    string         `json:"run_id"`
	Release  Release        `json:"release"`
	Status   string         `json:"status"`
	Problem  string         `json:"problem,omitempty"`
	Started  time.Time      `json:"started"`
	Finished time.Time      `json:"finished"`
	Canary   *PluginResult  `json:"canary,omitempty"`
	Plugins  []PluginResult `json:"plugins"`
	Findings int            `json:"findings"`
	// FindingsFile holds every valid finding from every plugin.
	FindingsFile string `json:"findings_file"`
	// Gate is the release decision, when the app has a gate policy.
	Gate *gate.Decision `json:"gate,omitempty"`
	// Deliveries says, per sink, whether the run was recorded there.
	Deliveries []sink.Delivery `json:"deliveries,omitempty"`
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
// could not start; a run that started and went wrong is a Record with
// StatusError.
func (o *Orchestrator) Run(ctx context.Context, rel Release) (Record, error) {
	rec := Record{Release: rel, Plugins: []PluginResult{}}
	app, ok := o.Registry.Apps[rel.App]
	if !ok {
		return rec, fmt.Errorf("app %q is not in the registry", rel.App)
	}
	if production(rel.Env) {
		return rec, errors.New("Seamline does not scan production")
	}
	env, ok := app.Environments[rel.Env]
	if !ok {
		return rec, fmt.Errorf("app %q has no environment %q in the registry", rel.App, rel.Env)
	}
	if rel.Profile == "" {
		rel.Profile = "release-fast"
		rec.Release.Profile = rel.Profile
	}
	profile, ok := app.Profiles[rel.Profile]
	if !ok {
		return rec, fmt.Errorf("app %q has no profile %q in the registry", rel.App, rel.Profile)
	}
	if rel.Version == "" || len(rel.Commit) < 7 {
		return rec, errors.New("a release needs a version and a commit of at least 7 characters")
	}
	if rel.OpenAPIFile != "" {
		abs, err := filepath.Abs(rel.OpenAPIFile)
		if err != nil {
			return rec, err
		}
		if st, err := os.Stat(abs); err != nil || st.IsDir() {
			return rec, fmt.Errorf("OpenAPI document %s is not a readable file", rel.OpenAPIFile)
		}
		rel.OpenAPIFile = abs
	}
	if len(o.Key) != ed25519.PrivateKeySize {
		return rec, errors.New("no ticket signing key")
	}

	rec.Started = time.Now().UTC()
	rec.RunID = rel.RunID
	if rec.RunID == "" {
		id, err := NewRunID()
		if err != nil {
			return rec, err
		}
		rec.RunID = id
	} else if !runIDPattern.MatchString(rec.RunID) {
		return rec, errors.New("run ID is malformed")
	}
	outAbs, err := filepath.Abs(o.OutDir)
	if err != nil {
		return rec, err
	}
	runDir := filepath.Join(outAbs, rec.RunID)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return rec, err
	}
	rec.FindingsFile = filepath.Join(runDir, "findings.jsonl")
	all, err := os.Create(rec.FindingsFile)
	if err != nil {
		return rec, err
	}
	defer all.Close()

	if rel.OpenAPIFile != "" {
		doc, err := os.ReadFile(rel.OpenAPIFile)
		if err != nil {
			return rec, err
		}
		if err := os.WriteFile(filepath.Join(runDir, OpenAPICopy), doc, 0o644); err != nil {
			return rec, err
		}
	}

	j := jobParams{rel: rel, app: app, env: env, runDir: runDir, runID: rec.RunID}

	// Sign-in check first. If a persona cannot sign in, the attack plugins
	// would run unauthenticated and report nothing, which looks like a pass.
	if len(app.Personas) > 0 {
		res := o.runJob(ctx, j, "canary", o.Registry.Canary, int64(len(app.Personas)+3), 1,
			map[string]string{"SEAMLINE_CANARY_PATH": app.CanaryPath}, true, nil)
		rec.Canary = &res
		if res.Status != StatusComplete {
			rec.Status = StatusError
			rec.Problem = "sign-in check failed, so no plugin was run: " + res.Problem
			return o.finish(rec, runDir, app)
		}
	}

	rec.Status = StatusComplete
	for _, name := range profile.Plugins {
		res := o.runJob(ctx, j, name, o.Registry.Plugins[name], profile.MaxRequests, profile.MaxMinutes, nil, false, all)
		rec.Plugins = append(rec.Plugins, res)
		rec.Findings += res.Findings
		switch {
		case res.Status == StatusError:
			rec.Status = StatusError
			if rec.Problem == "" {
				rec.Problem = fmt.Sprintf("plugin %s: %s", name, res.Problem)
			}
		case res.Status == StatusPartial && rec.Status == StatusComplete:
			rec.Status = StatusPartial
		}
	}
	return o.finish(rec, runDir, app)
}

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
	in := gate.Input{RunStatus: rec.Status, RunProblem: rec.Problem}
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

func (o *Orchestrator) finish(rec Record, runDir string, app App) (Record, error) {
	rec.Finished = time.Now().UTC()
	d, err := o.Gate(rec, runDir, app)
	if err != nil {
		// A gate that cannot decide is an error, not a pass.
		rec.Status = StatusError
		if rec.Problem == "" {
			rec.Problem = "the gate could not be evaluated: " + err.Error()
		}
	}
	rec.Gate = d
	if err := writeRecord(rec, runDir); err != nil {
		return rec, err
	}
	if len(o.Registry.Sinks) == 0 {
		return rec, nil
	}
	rec.Deliveries = o.Publish(context.WithoutCancel(context.Background()), rec, runDir, EventRunFinished)
	if why, failed := sink.Failed(rec.Deliveries); failed {
		// A result that was not recorded where it must be is not a result
		// anyone can rely on. The run is an error, whatever it found.
		rec.Status = StatusError
		rec.Problem = "the run could not be recorded: " + why
		if rec.Gate != nil {
			rec.Gate.Decision = gate.Error
			rec.Gate.Reasons = append(rec.Gate.Reasons, rec.Problem)
			rec.Gate.BlocksRelease = rec.Gate.Mode == gate.Enforce
		}
	}
	return rec, writeRecord(rec, runDir)
}

func writeRecord(rec Record, runDir string) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(runDir, "run.json"), append(data, '\n'), 0o644)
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

type jobParams struct {
	rel    Release
	app    App
	env    Environment
	runDir string
	runID  string
}

var readOnlyMethods = []string{"GET", "HEAD", "OPTIONS"}

// runJob issues one job and ticket, runs one plugin and checks its output.
func (o *Orchestrator) runJob(ctx context.Context, j jobParams, name string, plugin Plugin,
	maxRequests int64, maxMinutes int, extraEnv map[string]string, forceReadOnly bool, all *os.File) PluginResult {

	res := PluginResult{Plugin: name, JobID: j.runID + "-" + name, Status: StatusError, ExitCode: -1}
	fail := func(format string, args ...any) PluginResult {
		res.Problem = fmt.Sprintf(format, args...)
		return res
	}
	if !safeName.MatchString(name) {
		return fail("plugin name %q is not usable as a directory name", name)
	}
	res.Dir = filepath.Join(j.runDir, name)
	workDir := filepath.Join(res.Dir, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return fail("%v", err)
	}
	spec0 := Spec{
		JobID: res.JobID, Plugin: plugin, JobFile: filepath.Join(res.Dir, "job.json"), WorkDir: workDir,
		OpenAPI: j.rel.OpenAPIFile, Env: mergeEnv(plugin.Env, extraEnv),
		// The plugin gets its own time budget, then a short grace period.
		Timeout: time.Duration(maxMinutes)*time.Minute + 30*time.Second,
	}
	paths := o.Runner.Paths(spec0)
	// Some runners need time to start a plugin before its clock runs.
	allowance := time.Duration(0)
	if a, ok := o.Runner.(interface{ StartupAllowance() time.Duration }); ok {
		allowance = a.StartupAllowance()
	}

	target := map[string]any{"base_url": j.env.BaseURL}
	if paths.OpenAPI != "" {
		target["openapi"] = paths.OpenAPI
	}
	personas := j.app.Personas
	if personas == nil {
		personas = []string{}
	}
	job := map[string]any{
		"spec_version": "0.1", "job_id": res.JobID,
		"release":  map[string]any{"app": j.rel.App, "version": j.rel.Version, "commit": j.rel.Commit, "env": j.rel.Env},
		"target":   target,
		"personas": personas, "profile": j.rel.Profile,
		"budget": map[string]any{"max_requests": maxRequests, "max_minutes": maxMinutes},
	}
	raw, _ := json.MarshalIndent(job, "", "  ")
	var doc any
	_ = json.Unmarshal(raw, &doc)
	if problems, err := spec.ValidateNamed("job", doc); err != nil || len(problems) > 0 {
		return fail("the job does not match the spec: %v %s", err, strings.Join(problems, "; "))
	}
	if err := os.WriteFile(spec0.JobFile, append(raw, '\n'), 0o644); err != nil {
		return fail("%v", err)
	}

	methods := j.app.Methods
	if plugin.ReadOnly || forceReadOnly || len(methods) == 0 {
		methods = readOnlyMethods
	}
	now := time.Now()
	tok, err := ticket.Sign(o.Key, ticket.Claims{
		JobID: res.JobID, App: j.rel.App, Env: j.rel.Env, Hosts: j.env.Hosts,
		Methods: methods, DenyPaths: j.app.DenyPaths, MaxRequests: maxRequests, Personas: j.app.Personas,
		Services: plugin.Services, ServiceRequests: plugin.ServiceRequests,
		IssuedAt: now.Unix(),
		// The ticket outlives the plugin's timeout by a minute and no more.
		Expires: now.Add(spec0.Timeout + allowance + time.Minute).Unix(),
	})
	if err != nil {
		return fail("%v", err)
	}
	proxy, _ := url.Parse(o.Registry.ProxyURL)
	proxy.User = url.UserPassword(res.JobID, tok)
	spec0.ProxyURL = proxy.String()

	runCtx, cancel := context.WithTimeout(ctx, spec0.Timeout+allowance)
	defer cancel()
	code, runErr := o.Runner.Run(runCtx, spec0)
	res.ExitCode = code

	if b, err := os.ReadFile(filepath.Join(workDir, "out", "summary.json")); err == nil && json.Valid(b) {
		res.Summary = json.RawMessage(bytes.TrimSpace(b))
	}
	n, findErr := collectFindings(filepath.Join(workDir, "out", "findings.jsonl"), res.JobID, all)
	res.Findings = n

	switch {
	case runErr != nil:
		return fail("could not run to completion: %v", runErr)
	case findErr != nil:
		// A plugin whose findings cannot be trusted is a failed plugin.
		return fail("%v", findErr)
	case code == 0 && res.Summary == nil:
		return fail("the plugin exited 0 but left no summary")
	case code == 0:
		res.Status = StatusComplete
	case code == 2:
		res.Status = StatusPartial
		res.Problem = "the plugin stopped early (budget or time)"
	default:
		res.Problem = fmt.Sprintf("the plugin failed with exit code %d", code)
		if s := problemFrom(res.Summary); s != "" {
			res.Problem += ": " + s
		}
	}
	return res
}

func mergeEnv(maps ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func problemFrom(summary json.RawMessage) string {
	var s struct {
		Problem string `json:"problem"`
	}
	_ = json.Unmarshal(summary, &s)
	return s.Problem
}

// collectFindings checks every finding a plugin wrote against the spec and
// against the job it was issued, and appends the valid ones to the run's
// findings file. Any invalid line is an error.
func collectFindings(file, jobID string, all *os.File) (int, error) {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 8<<20)
	n, line := 0, 0
	for sc.Scan() {
		line++
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(sc.Bytes(), &doc); err != nil {
			return n, fmt.Errorf("findings line %d is not JSON", line)
		}
		if problems, err := spec.ValidateNamed("finding", doc); err != nil || len(problems) > 0 {
			return n, fmt.Errorf("findings line %d does not match the spec: %v %s", line, err, strings.Join(problems, "; "))
		}
		unmapped, _ := doc["unmapped"].(map[string]any)
		seam, _ := unmapped["seamline"].(map[string]any)
		if got, _ := seam["job_id"].(string); got != jobID {
			return n, fmt.Errorf("findings line %d claims job %q, not the job this plugin was given", line, got)
		}
		if all != nil {
			if _, err := all.Write(append(bytes.TrimSpace(sc.Bytes()), '\n')); err != nil {
				return n, err
			}
		}
		n++
	}
	return n, sc.Err()
}
