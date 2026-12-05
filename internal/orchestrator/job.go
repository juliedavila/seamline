// One plugin job: its job file and ticket, the run, and the checks on what
// the plugin handed back.

package orchestrator

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/spec"
	"github.com/juliedavila/seamline/internal/ticket"
)

// jobParams is what every job in one run shares.
type jobParams struct {
	rel    Release
	app    App
	env    Environment
	runDir string
	runID  string
}

// pluginJob is what differs from one job to the next.
type pluginJob struct {
	name        string
	plugin      Plugin
	maxRequests int64
	maxMinutes  int
	env         map[string]string // added to the plugin's own environment
	readOnly    bool              // hold the job to read-only methods whatever the app allows
	findings    *os.File          // the run's findings file; nil when findings are not kept
}

// SpecVersion is the version of the spec this harness writes: jobs, and
// the events sent to sinks. Readers accept any version with the same major.
const SpecVersion = "1.0"

// A plugin gets its profile's minutes and then a short grace period. They
// are variables so that a test can make a minute short.
var (
	minute = time.Minute
	grace  = 30 * time.Second
)

// PersonaSwapWritesEnv is the setting that makes persona-swap send writes.
// The registry reads it to keep a writing plugin from running beside others.
const PersonaSwapWritesEnv = "SEAMLINE_PERSONA_SWAP_WRITES"

var specVersion1 = regexp.MustCompile(`^1\.[0-9]+$`)

// ReadRecord reads a run record from a file, as a reader: fields it does not
// know are ignored, and a record of another major version is refused.
func ReadRecord(path string) (Record, error) {
	var rec Record
	raw, err := os.ReadFile(path)
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return rec, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if !specVersion1.MatchString(rec.SpecVersion) {
		return rec, fmt.Errorf("%s has spec_version %q; this harness reads 1.x", filepath.Base(path), rec.SpecVersion)
	}
	return rec, nil
}

var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var readOnlyMethods = []string{"GET", "HEAD", "OPTIONS"}

// runJob issues one job and ticket, runs one plugin and checks its output.
func (o *Orchestrator) runJob(ctx context.Context, j jobParams, pj pluginJob) PluginResult {
	res := PluginResult{Plugin: pj.name, JobID: j.runID + "-" + pj.name, Status: StatusError, ExitCode: -1,
		Image: pj.plugin.Image, TaskDefinition: pj.plugin.TaskDefinition}
	log := o.runLog(j.runID, j.rel)
	log.Info("run", "event", "plugin_started", "plugin", res.Plugin, "job", res.JobID)
	defer logPluginFinished(log, &res)
	fail := func(format string, args ...any) PluginResult {
		res.Problem = fmt.Sprintf(format, args...)
		return res
	}
	if !safeName.MatchString(pj.name) {
		return fail("plugin name %q is not usable as a directory name", pj.name)
	}
	res.Dir = filepath.Join(j.runDir, pj.name)
	workDir := filepath.Join(res.Dir, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return fail("%v", err)
	}
	sp := Spec{
		JobID: res.JobID, Plugin: pj.plugin, JobFile: filepath.Join(res.Dir, "job.json"), WorkDir: workDir,
		OpenAPI: j.rel.OpenAPIFile, Env: mergeEnv(pj.plugin.Env, pj.env),
		// The plugin gets its own time budget, then a short grace period.
		Timeout: time.Duration(pj.maxMinutes)*minute + grace,
	}
	// Some runners need time to start a plugin before its clock runs.
	allowance := time.Duration(0)
	if a, ok := o.Runner.(interface{ StartupAllowance() time.Duration }); ok {
		allowance = a.StartupAllowance()
	}

	if err := writeJobFile(sp.JobFile, j, pj, res.JobID, o.Runner.Paths(sp).OpenAPI); err != nil {
		return fail("%v", err)
	}
	// The ticket outlives the plugin's timeout by a minute and no more.
	tok, err := o.signTicket(j, pj, res.JobID, sp.Timeout+allowance+time.Minute)
	if err != nil {
		return fail("%v", err)
	}
	proxy, _ := url.Parse(o.Registry.ProxyURL)
	proxy.User = url.UserPassword(res.JobID, tok)
	sp.ProxyURL = proxy.String()

	runCtx, cancel := context.WithTimeout(ctx, sp.Timeout+allowance)
	defer cancel()
	var digest string
	sp.ImageDigest = &digest
	code, runErr := o.Runner.Run(runCtx, sp)
	res.ExitCode = code
	// A runner's word for what ran is recorded only in the one shape a
	// digest has.
	if imageDigest.MatchString(digest) {
		res.ImageDigest = digest
	}

	// The plugin could write to its work directory, so what it left there
	// is read as hostile input: plain files only, within a size limit.
	summary, outErr := readSummary(workDir)
	res.Summary = summary
	n, findErr := collectFindings(workDir, res.JobID, pj.findings)
	res.Findings = n
	if outErr == nil {
		outErr = findErr
	}
	res.Status, res.Problem = judge(code, runErr, outErr, res.Summary)
	return res
}

// writeJobFile writes the job a plugin reads, after checking it against the
// spec. openAPI is where the plugin will find the OpenAPI document, if any.
func writeJobFile(file string, j jobParams, pj pluginJob, jobID, openAPI string) error {
	target := map[string]any{"base_url": j.env.BaseURL}
	if openAPI != "" {
		target["openapi"] = openAPI
	}
	personas := j.app.Personas
	if personas == nil {
		personas = []string{}
	}
	job := map[string]any{
		"spec_version": SpecVersion, "job_id": jobID,
		"release":  map[string]any{"app": j.rel.App, "version": j.rel.Version, "commit": j.rel.Commit, "env": j.rel.Env},
		"target":   target,
		"personas": personas, "profile": j.rel.Profile,
		"budget": map[string]any{"max_requests": pj.maxRequests, "max_minutes": pj.maxMinutes},
	}
	if len(j.app.PersonaIdentities) > 0 {
		job["persona_identities"] = j.app.PersonaIdentities
	}
	raw, _ := json.MarshalIndent(job, "", "  ")
	var doc any
	_ = json.Unmarshal(raw, &doc)
	if problems, err := spec.ValidateNamed("job", doc); err != nil || len(problems) > 0 {
		return fmt.Errorf("the job does not match the spec: %w %s", err, strings.Join(problems, "; "))
	}
	return os.WriteFile(file, append(raw, '\n'), 0o644)
}

// signTicket issues the ticket that fixes what the job may do at the proxy.
func (o *Orchestrator) signTicket(j jobParams, pj pluginJob, jobID string, life time.Duration) (string, error) {
	methods := j.app.Methods
	if pj.plugin.ReadOnly || pj.readOnly || len(methods) == 0 {
		methods = readOnlyMethods
	}
	now := time.Now()
	return ticket.Sign(o.Key, ticket.Claims{
		JobID: jobID, App: j.rel.App, Env: j.rel.Env, Hosts: j.env.Hosts,
		Methods: methods, DenyPaths: j.app.DenyPaths, MaxRequests: pj.maxRequests, Personas: j.app.Personas,
		Services: pj.plugin.Services, ServiceRequests: pj.plugin.ServiceRequests,
		IssuedAt: now.Unix(), Expires: now.Add(life).Unix(),
	})
}

// judge turns what a plugin left behind into a status. Only a clean exit
// with a summary and trustworthy findings counts as complete.
func judge(code int, runErr, findErr error, summary json.RawMessage) (status, problem string) {
	switch {
	case runErr != nil:
		return StatusError, fmt.Sprintf("could not run to completion: %v", runErr)
	case findErr != nil:
		// A plugin whose findings cannot be trusted is a failed plugin.
		return StatusError, findErr.Error()
	case code == 0 && summary == nil:
		return StatusError, "the plugin exited 0 but left no summary"
	case code == 0:
		return StatusComplete, ""
	case code == 2:
		return StatusPartial, "the plugin stopped early (budget or time)"
	}
	problem = fmt.Sprintf("the plugin failed with exit code %d", code)
	if s := problemFrom(summary); s != "" {
		problem += ": " + s
	}
	return StatusError, problem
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
func collectFindings(workDir, jobID string, all *os.File) (int, error) {
	f, err := openOutput(workDir, "findings.jsonl", maxFindingsBytes)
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
		if problems, err := spec.ValidateNamedAsReader("finding", doc); err != nil || len(problems) > 0 {
			return n, fmt.Errorf("findings line %d does not match the spec: %w %s", line, err, strings.Join(problems, "; "))
		}
		// Two keys that differ only in case read as one field to some
		// readers and as two to others. Whoever reads the stored finding
		// later must see what was validated here, so such a line is refused.
		if key := caseCollision(doc); key != "" {
			return n, fmt.Errorf("findings line %d has two fields named %q that differ only in case", line, key)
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

// caseCollision returns a field name that appears twice in one object, at
// any depth, when case is ignored. It returns "" when there is none.
func caseCollision(v any) string {
	switch t := v.(type) {
	case map[string]any:
		seen := map[string]bool{}
		for k, child := range t {
			folded := strings.ToLower(k)
			if seen[folded] {
				return folded
			}
			seen[folded] = true
			if found := caseCollision(child); found != "" {
				return found
			}
		}
	case []any:
		for _, child := range t {
			if found := caseCollision(child); found != "" {
				return found
			}
		}
	}
	return ""
}
