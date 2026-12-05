// Package schemathesis adapts the Schemathesis API fuzzer to the Seamline
// plugin contract. It runs the upstream tool as a subprocess, pointed at the
// scope proxy, then turns the tool's report into spec-valid findings.
//
// Only one of Schemathesis's checks is enabled: not_a_server_error. A 5xx on
// generated input is a robustness signal with few false positives. Its
// schema-conformance checks are useful to developers but are not security
// findings, so they are left out of release-time runs.
package schemathesis

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/pluginkit"
)

// Info identifies this plugin in its findings.
var Info = pluginkit.Plugin{Name: "schemathesis", Version: "0.1.0"}

const evidenceBody = 2048

// Options tune a run.
type Options struct {
	Binary      string // the Schemathesis CLI; defaults to "st"
	MaxExamples int    // examples per operation; defaults to 25
	Persona     string // persona to fuzz as; defaults to the job's first
}

// Summary is the adapter's account of its run.
type Summary struct {
	Plugin        string `json:"plugin"`
	Tool          string `json:"tool"`
	Persona       string `json:"persona"`
	Requests      int64  `json:"requests"`
	Findings      int    `json:"findings"`
	Unconfirmed   int    `json:"findings_unconfirmed"`
	Operations    int    `json:"operations"`
	Authenticated int64  `json:"authenticated_responses"`
	StopReason    string `json:"stop_reason"`
	Partial       bool   `json:"partial"`
}

// Failure is one failed check from a Schemathesis report.
type Failure struct {
	Operation   string // "POST /orders"
	Check       string // "not_a_server_error"
	Code        string // "ST101"
	Title       string
	Method      string
	URI         string
	ContentType string
	Body        []byte
	Status      int
	Response    []byte
}

// Report is what the adapter reads out of a Schemathesis NDJSON report.
type Report struct {
	Version    string
	Operations int
	StopReason string // empty when the engine never finished
	Failures   []Failure
}

// Run executes Schemathesis and reports what it found.
func Run(ctx context.Context, k *pluginkit.Kit, o Options) (Summary, error) {
	if o.Binary == "" {
		o.Binary = "st"
	}
	if o.MaxExamples <= 0 {
		o.MaxExamples = 25
	}
	if o.Persona == "" && len(k.Job.Personas) > 0 {
		o.Persona = k.Job.Personas[0]
	}
	sum := Summary{Plugin: Info.Name, Persona: o.Persona}
	if k.Job.Target.OpenAPI == "" {
		return sum, errors.New("this plugin needs target.openapi in the job")
	}

	// The tool's requests bypass the Kit, so the proxy's count is the truth.
	// Other plugins may share the job, so measure this run as a difference.
	before, err := k.ProxyStats(ctx)
	if err != nil {
		return sum, fmt.Errorf("read proxy stats: %w", err)
	}

	reportDir := filepath.Join(k.WorkDir(), "schemathesis-report")
	if err := os.RemoveAll(reportDir); err != nil {
		return sum, err
	}
	cmd := exec.CommandContext(ctx, o.Binary, toolArgs(k, o, reportDir)...)
	// The tool gets its proxy from --proxy only. Proxy variables inherited
	// from the environment could send traffic somewhere else.
	cmd.Env = cleanEnv(os.Environ())
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	runErr := cmd.Run()

	rep, err := latestReport(reportDir, runErr, &output)
	if err != nil {
		return sum, err
	}
	sum.Tool = "schemathesis " + rep.Version
	sum.Operations = rep.Operations
	sum.StopReason = rep.StopReason
	switch {
	case rep.StopReason == "" && ctx.Err() != nil:
		// The job's time budget ran out. Keep what was found so far.
		sum.StopReason, sum.Partial = "time budget exhausted", true
	case rep.StopReason == "":
		return sum, fmt.Errorf("schemathesis did not finish (%w): %s", runErr, tail(output.String(), 600))
	default:
		sum.Partial = rep.StopReason != "completed"
	}
	// Replay and bookkeeping get their own short allowance, so findings from
	// a run that used its whole budget are still confirmed and filed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()

	if err := reportFailures(ctx, k, o, rep.Failures, &sum); err != nil {
		return sum, err
	}

	after, err := k.ProxyStats(ctx)
	if err != nil {
		return sum, fmt.Errorf("read proxy stats: %w", err)
	}
	err = count(&sum, k, o, before, after)
	return sum, err
}

// toolArgs builds the Schemathesis command line for a run.
func toolArgs(k *pluginkit.Kit, o Options, reportDir string) []string {
	// No --max-time: with it Schemathesis keeps fuzzing until the time is
	// used up. The run is bounded by examples per operation, and the caller's
	// context enforces the job's time budget.
	args := []string{"run", k.Job.Target.OpenAPI,
		"--url", k.Job.Target.BaseURL,
		"--proxy", k.ProxyURL(),
		"--checks", "not_a_server_error",
		"--max-examples", strconv.Itoa(o.MaxExamples),
		"--request-timeout", "10",
		"--seed", "1",
		"--report", "ndjson",
		"--report-dir", reportDir,
	}
	if o.Persona != "" {
		args = append(args, "-H", pluginkit.PersonaHeader+": "+o.Persona)
	}
	if ca := k.CAFile(); ca != "" {
		args = append(args, "--tls-verify", ca)
	}
	return args
}

// latestReport reads the newest report the tool left in reportDir. runErr
// and output are how the tool ended and what it printed, for the error when
// there is no report.
func latestReport(reportDir string, runErr error, output *bytes.Buffer) (Report, error) {
	// Schemathesis exits non-zero when it finds failures, so the report, not
	// the exit code, says whether the run happened.
	files, _ := filepath.Glob(filepath.Join(reportDir, "*.ndjson"))
	if len(files) == 0 {
		return Report{}, fmt.Errorf("schemathesis produced no report (%w): %s", runErr, tail(output.String(), 600))
	}
	sort.Strings(files)
	f, err := os.Open(files[len(files)-1])
	if err != nil {
		return Report{}, err
	}
	defer f.Close()
	return ParseReport(f)
}

// reportFailures replays each failure and files it as a finding, counting
// in the summary the ones the replay did not confirm.
func reportFailures(ctx context.Context, k *pluginkit.Kit, o Options, failures []Failure, sum *Summary) error {
	// One finding per operation and check, however many inputs triggered it.
	seen := map[string]bool{}
	for _, fl := range failures {
		key := fl.Operation + "|" + fl.Check
		if seen[key] {
			continue
		}
		seen[key] = true
		confirmed, replay := confirm(ctx, k, o.Persona, fl)
		if !confirmed {
			sum.Unconfirmed++
		}
		method, path, _ := strings.Cut(fl.Operation, " ")
		if err := k.Report(pluginkit.Finding{
			Check:    "server-error",
			Title:    "Server error on generated input",
			Severity: 3,
			Weakness: "Improper handling of unexpected input",
			CWE:      "CWE-755",
			Method:   method,
			Path:     path,
			Description: fmt.Sprintf("%s answered %d to input generated from its own API description (Schemathesis check %s, %s).",
				fl.Operation, fl.Status, fl.Check, fl.Code),
			Persona:       o.Persona,
			Authenticated: o.Persona != "",
			Confirmed:     confirmed,
		}, map[string][]byte{"exchange.txt": evidence(fl, replay)}); err != nil {
			return err
		}
	}
	return nil
}

// count fills in the summary's totals from the proxy's counts before and
// after the run. It fails when the persona never got an authenticated
// response in a run that was otherwise complete.
func count(sum *Summary, k *pluginkit.Kit, o Options, before, after pluginkit.ProxyStats) error {
	sum.Requests = after.Requests - before.Requests
	sum.Findings = k.Findings()
	if k.Job.Budget.MaxRequests > 0 && sum.Requests >= k.Job.Budget.MaxRequests {
		sum.Partial = true
	}
	if o.Persona != "" {
		sum.Authenticated = after.Personas[o.Persona].Authenticated - before.Personas[o.Persona].Authenticated
		if sum.Authenticated == 0 && !sum.Partial {
			return fmt.Errorf("persona %s never received an authenticated response; this is a coverage failure, not a clean scan", o.Persona)
		}
	}
	return nil
}

// confirm replays the failing request once. A finding is confirmed only if
// the server errors again.
func confirm(ctx context.Context, k *pluginkit.Kit, persona string, fl Failure) (bool, *pluginkit.Response) {
	u, err := url.Parse(fl.URI)
	if err != nil {
		return false, nil
	}
	path := u.EscapedPath()
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	resp, err := k.Send(ctx, fl.Method, path, persona, fl.ContentType, fl.Body)
	if err != nil {
		return false, nil
	}
	return resp.Status >= 500 && resp.BlockReason == "", resp
}

func evidence(fl Failure, replay *pluginkit.Response) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "--- reported by schemathesis (%s, %s)\n%s %s\n", fl.Check, fl.Code, fl.Method, fl.URI)
	if fl.ContentType != "" {
		fmt.Fprintf(&b, "content-type: %s\n", fl.ContentType)
	}
	fmt.Fprintf(&b, "%s\n\nstatus: %d\n%s\n\n", clip(fl.Body), fl.Status, clip(fl.Response))
	if replay != nil {
		fmt.Fprintf(&b, "--- replayed by the adapter\nstatus: %d\n%s\n", replay.Status, clip(replay.Body))
	} else {
		b.WriteString("--- replay failed: the request could not be re-sent\n")
	}
	return b.Bytes()
}

func clip(data []byte) []byte {
	data = bytes.TrimSpace(data)
	if len(data) > evidenceBody {
		return append(append([]byte(nil), data[:evidenceBody]...), []byte("\n[truncated]")...)
	}
	return data
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

// cleanEnv drops proxy settings inherited from the environment.
func cleanEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(name) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out = append(out, kv)
	}
	return out
}

// ParseReport reads a Schemathesis NDJSON report. Each line is an object
// with a single key naming the event.
func ParseReport(r io.Reader) (Report, error) {
	var rep Report
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var event map[string]json.RawMessage
		if err := json.Unmarshal(line, &event); err != nil {
			return rep, fmt.Errorf("report line is not JSON: %w", err)
		}
		for name, raw := range event {
			switch name {
			case "Initialize":
				var v struct {
					Version string `json:"schemathesis_version"`
				}
				_ = json.Unmarshal(raw, &v)
				rep.Version = v.Version
			case "LoadingFinished":
				var v struct {
					Statistic struct {
						Operations struct {
							Selected int `json:"selected"`
						} `json:"operations"`
					} `json:"statistic"`
				}
				_ = json.Unmarshal(raw, &v)
				rep.Operations = v.Statistic.Operations.Selected
			case "EngineFinished":
				var v struct {
					StopReason string `json:"stop_reason"`
				}
				_ = json.Unmarshal(raw, &v)
				rep.StopReason = v.StopReason
			case "ScenarioFinished":
				rep.Failures = append(rep.Failures, scenarioFailures(raw)...)
			}
		}
	}
	return rep, sc.Err()
}

type b64 struct {
	Data string `json:"$base64"`
}

func (b *b64) bytes() []byte {
	if b == nil {
		return nil
	}
	out, _ := base64.StdEncoding.DecodeString(b.Data)
	return out
}

// recordedCheck is one check's outcome in a scenario's record.
type recordedCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	FailureInfo struct {
		Failure struct {
			Code      string `json:"code"`
			Title     string `json:"title"`
			Operation string `json:"operation"`
		} `json:"failure"`
	} `json:"failure_info"`
}

// interaction is one request of a scenario and the answer it got.
type interaction struct {
	Request struct {
		Method  string              `json:"method"`
		URI     string              `json:"uri"`
		Headers map[string][]string `json:"headers"`
		Body    *b64                `json:"body"`
	} `json:"request"`
	Response *struct {
		Status  int  `json:"status_code"`
		Content *b64 `json:"content"`
	} `json:"response"`
}

func scenarioFailures(raw json.RawMessage) []Failure {
	var v struct {
		Recorder struct {
			Label        string                     `json:"label"`
			Checks       map[string][]recordedCheck `json:"checks"`
			Interactions map[string]interaction     `json:"interactions"`
		} `json:"recorder"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []Failure
	ids := make([]string, 0, len(v.Recorder.Checks))
	for id := range v.Recorder.Checks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, c := range v.Recorder.Checks[id] {
			if c.Status != "failure" {
				continue
			}
			in, ok := v.Recorder.Interactions[id]
			if !ok || in.Response == nil {
				continue
			}
			out = append(out, failureOf(v.Recorder.Label, c, in))
		}
	}
	return out
}

// failureOf describes a failed check and the answered request it failed on.
// label is the scenario's label.
func failureOf(label string, c recordedCheck, in interaction) Failure {
	fl := Failure{
		Operation: label, Check: c.Name,
		Code: c.FailureInfo.Failure.Code, Title: c.FailureInfo.Failure.Title,
		Method: in.Request.Method, URI: in.Request.URI, Body: in.Request.Body.bytes(),
		Status: in.Response.Status, Response: in.Response.Content.bytes(),
	}
	for name, values := range in.Request.Headers {
		if strings.EqualFold(name, "Content-Type") && len(values) > 0 {
			fl.ContentType = values[0]
		}
	}
	// A stateful scenario's label is not an operation. Prefer the
	// operation the failed check names, then fall back to the
	// request itself.
	if op := c.FailureInfo.Failure.Operation; isOperation(op) {
		fl.Operation = op
	} else if !isOperation(fl.Operation) {
		if u, err := url.Parse(fl.URI); err == nil {
			fl.Operation = fl.Method + " " + u.Path
		}
	}
	return fl
}

// isOperation reports whether s looks like "METHOD /path".
func isOperation(s string) bool {
	method, path, ok := strings.Cut(s, " ")
	return ok && method != "" && strings.HasPrefix(path, "/") && !strings.Contains(path, " ")
}

// Timeout is the wall-clock limit an adapter binary should give a run.
func Timeout(k *pluginkit.Kit) time.Duration {
	return time.Duration(k.Job.Budget.MaxMinutes) * time.Minute
}
