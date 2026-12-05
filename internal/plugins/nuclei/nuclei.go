// Package nuclei adapts the Nuclei template scanner to the Seamline plugin
// contract. It runs the upstream tool as a subprocess pointed at the scope
// proxy, restricted to HTTP templates from a curated directory, then turns
// its JSONL results into spec-valid findings.
//
// It makes two passes: one unauthenticated, one as a persona. A match in the
// unauthenticated pass is the more serious result, so the same match in the
// persona pass is not reported twice.
package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/pluginkit"
)

// Info identifies this plugin in its findings.
var Info = pluginkit.Plugin{Name: "nuclei", Version: "0.1.0"}

const evidenceBody = 2048

// Options tune a run.
type Options struct {
	Binary    string // the Nuclei CLI; defaults to "nuclei"
	Templates string // directory of templates to run; required
	Persona   string // persona for the authenticated pass; defaults to the job's first
	Debug     bool   // print the tool's raw output to stderr
}

// Summary is the adapter's account of its run.
type Summary struct {
	Plugin        string   `json:"plugin"`
	Tool          string   `json:"tool"`
	Passes        []string `json:"passes"`
	Requests      int64    `json:"requests"`
	Findings      int      `json:"findings"`
	Unconfirmed   int      `json:"findings_unconfirmed"`
	Authenticated int64    `json:"authenticated_responses"`
	Partial       bool     `json:"partial"`
}

// Result is one match from Nuclei's JSONL output.
type Result struct {
	TemplateID  string
	Name        string
	Description string
	Severity    string
	CWE         string // "CWE-200", or empty
	MatchedAt   string
	Method      string
	Request     string
	Response    string
	Status      int
}

// Run executes Nuclei and reports what it found.
func Run(ctx context.Context, k *pluginkit.Kit, o Options) (Summary, error) {
	if o.Binary == "" {
		o.Binary = "nuclei"
	}
	if o.Persona == "" && len(k.Job.Personas) > 0 {
		o.Persona = k.Job.Personas[0]
	}
	sum := Summary{Plugin: Info.Name, Passes: []string{}}
	if entries, err := os.ReadDir(o.Templates); err != nil || len(entries) == 0 {
		return sum, fmt.Errorf("no templates in %q: the plugin runs only a curated template directory", o.Templates)
	}
	sum.Tool = "nuclei " + version(ctx, k, o)

	// The tool's requests bypass the Kit, so the proxy's count is the truth.
	before, err := k.ProxyStats(ctx)
	if err != nil {
		return sum, fmt.Errorf("read proxy stats: %w", err)
	}

	hits, err := scanPasses(ctx, k, o, &sum)
	if err != nil {
		return sum, err
	}

	// Replay and bookkeeping get their own short allowance.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	for _, h := range hits {
		confirmed, err := reportHit(ctx, k, h)
		if !confirmed {
			sum.Unconfirmed++
		}
		if err != nil {
			return sum, err
		}
	}

	after, err := k.ProxyStats(ctx)
	if err != nil {
		return sum, fmt.Errorf("read proxy stats: %w", err)
	}
	err = count(&sum, k, o, before, after)
	return sum, err
}

// hit is one match and the persona whose pass found it.
type hit struct {
	res     Result
	persona string
}

// scanPasses runs the unauthenticated pass, then the persona's, and returns
// each distinct match once, under the first pass that found it.
func scanPasses(ctx context.Context, k *pluginkit.Kit, o Options, sum *Summary) ([]hit, error) {
	passes := []string{""} // unauthenticated first
	if o.Persona != "" {
		passes = append(passes, o.Persona)
	}
	var hits []hit
	seen := map[string]bool{}
	for _, persona := range passes {
		label := persona
		if label == "" {
			label = "unauthenticated"
		}
		sum.Passes = append(sum.Passes, label)
		results, err := scan(ctx, k, o, persona)
		if err != nil {
			return nil, fmt.Errorf("%s pass: %w", label, err)
		}
		for _, res := range results {
			key := res.TemplateID + "|" + res.Method + "|" + pathOf(res.MatchedAt)
			if seen[key] {
				continue
			}
			seen[key] = true
			hits = append(hits, hit{res, persona})
		}
	}
	return hits, nil
}

// reportHit replays a match and files it as a finding. It says whether the
// replay confirmed the match.
func reportHit(ctx context.Context, k *pluginkit.Kit, h hit) (confirmed bool, err error) {
	path := pathOf(h.res.MatchedAt)
	confirmed, replay := confirm(ctx, k, h.persona, h.res)
	desc := h.res.Description
	if desc == "" {
		desc = h.res.Name
	}
	who := "without authentication"
	if h.persona != "" {
		who = "as persona " + h.persona
	}
	return confirmed, k.Report(pluginkit.Finding{
		Check:         h.res.TemplateID,
		Title:         h.res.Name,
		Description:   fmt.Sprintf("%s Matched by Nuclei template %s at %s %s, %s.", strings.TrimSpace(desc), h.res.TemplateID, h.res.Method, path, who),
		Severity:      severityID(h.res.Severity),
		Weakness:      h.res.Name,
		CWE:           h.res.CWE,
		Method:        h.res.Method,
		Path:          path,
		Persona:       h.persona,
		Authenticated: h.persona != "",
		Confirmed:     confirmed,
	}, map[string][]byte{"exchange.txt": evidence(h.res, h.persona, replay)})
}

// count fills in the summary's totals from the proxy's counts before and
// after the run. It fails when the persona was refused on every request.
func count(sum *Summary, k *pluginkit.Kit, o Options, before, after pluginkit.ProxyStats) error {
	sum.Requests = after.Requests - before.Requests
	sum.Findings = k.Findings()
	if k.Job.Budget.MaxRequests > 0 && sum.Requests >= k.Job.Budget.MaxRequests {
		sum.Partial = true
	}
	if o.Persona != "" {
		p0, p1 := before.Personas[o.Persona], after.Personas[o.Persona]
		sum.Authenticated = p1.Authenticated - p0.Authenticated
		// Templates often probe paths that do not exist, so "no authenticated
		// response" alone proves nothing. Being refused every time does.
		if sum.Authenticated == 0 && p1.Rejected-p0.Rejected > 0 {
			return fmt.Errorf("persona %s was refused on every request; this is a coverage failure, not a clean scan", o.Persona)
		}
	}
	return nil
}

// scan runs one Nuclei pass and returns its matches.
func scan(ctx context.Context, k *pluginkit.Kit, o Options, persona string) ([]Result, error) {
	name := persona
	if name == "" {
		name = "unauthenticated"
	}
	out := filepath.Join(k.WorkDir(), "nuclei-"+name+".jsonl")
	_ = os.Remove(out)
	home := filepath.Join(k.WorkDir(), "nuclei-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		return nil, err
	}
	args := []string{
		"-u", k.Job.Target.BaseURL,
		"-t", o.Templates,
		"-pt", "http", // HTTP templates only: no code, headless, DNS or raw TCP
		"-proxy", k.ProxyURL(),
		"-jsonl-export", out,
		"-disable-update-check",
		"-no-interactsh", // out-of-band callbacks are off by default
		"-no-color",
		"-silent",
		"-timeout", "10",
		"-retries", "0",
	}
	if persona != "" {
		args = append(args, "-H", pluginkit.PersonaHeader+": "+persona)
	}
	cmd := exec.CommandContext(ctx, o.Binary, args...)
	cmd.Env = append(cleanEnv(os.Environ()), "HOME="+home)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	runErr := cmd.Run()
	if o.Debug {
		fmt.Fprintf(os.Stderr, "--- nuclei (%s pass) exit=%v\n%s\n", name, runErr, tail(output.String(), 4000))
	}
	if runErr != nil {
		return nil, fmt.Errorf("nuclei failed (%w): %s", runErr, tail(output.String(), 800))
	}
	f, err := os.Open(out)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // no matches, no file
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if o.Debug {
		raw, _ := os.ReadFile(out)
		fmt.Fprintf(os.Stderr, "--- nuclei results (%s pass)\n%s\n", name, tail(string(raw), 4000))
	}
	return ParseResults(f)
}

var versionRE = regexp.MustCompile(`v?\d+\.\d+\.\d+`)

func version(ctx context.Context, k *pluginkit.Kit, o Options) string {
	home := filepath.Join(k.WorkDir(), "nuclei-home")
	_ = os.MkdirAll(home, 0o755)
	cmd := exec.CommandContext(ctx, o.Binary, "-version", "-disable-update-check")
	cmd.Env = append(cleanEnv(os.Environ()), "HOME="+home)
	out, _ := cmd.CombinedOutput()
	if v := versionRE.FindString(string(out)); v != "" {
		return strings.TrimPrefix(v, "v")
	}
	return "unknown"
}

// confirm replays a GET match once. It is confirmed when the target answers
// with the same status again. Other methods are left unconfirmed.
func confirm(ctx context.Context, k *pluginkit.Kit, persona string, res Result) (bool, *pluginkit.Response) {
	if res.Method != http.MethodGet {
		return false, nil
	}
	u, err := url.Parse(res.MatchedAt)
	if err != nil {
		return false, nil
	}
	path := u.EscapedPath()
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	resp, err := k.Get(ctx, persona, path)
	if err != nil {
		return false, nil
	}
	return resp.BlockReason == "" && (res.Status == 0 && resp.OK() || resp.Status == res.Status), resp
}

func evidence(res Result, persona string, replay *pluginkit.Response) []byte {
	who := "unauthenticated"
	if persona != "" {
		who = "as " + persona
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "--- matched by nuclei template %s (%s)\n%s %s\n\n", res.TemplateID, who, res.Method, res.MatchedAt)
	if res.Response != "" {
		fmt.Fprintf(&b, "%s\n\n", clip([]byte(res.Response)))
	}
	if replay != nil {
		fmt.Fprintf(&b, "--- replayed by the adapter\nstatus: %d\n%s\n", replay.Status, clip(replay.Body))
	} else {
		b.WriteString("--- not replayed\n")
	}
	return b.Bytes()
}

// ParseResults reads Nuclei's JSONL output: one match per line.
func ParseResults(r io.Reader) ([]Result, error) {
	var out []Result
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var v struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name           string `json:"name"`
				Description    string `json:"description"`
				Severity       string `json:"severity"`
				Classification struct {
					CWE json.RawMessage `json:"cwe-id"`
				} `json:"classification"`
			} `json:"info"`
			MatchedAt     string `json:"matched-at"`
			URL           string `json:"url"`
			Request       string `json:"request"`
			Response      string `json:"response"`
			MatcherStatus *bool  `json:"matcher-status"`
		}
		if err := json.Unmarshal(line, &v); err != nil {
			return out, fmt.Errorf("result line is not JSON: %w", err)
		}
		if v.TemplateID == "" || (v.MatcherStatus != nil && !*v.MatcherStatus) {
			continue
		}
		res := Result{
			TemplateID: v.TemplateID, Name: v.Info.Name, Description: v.Info.Description,
			Severity: v.Info.Severity, CWE: cwe(v.Info.Classification.CWE),
			MatchedAt: v.MatchedAt, Request: v.Request, Response: v.Response,
			Method: "GET",
		}
		if res.MatchedAt == "" {
			res.MatchedAt = v.URL
		}
		if res.Name == "" {
			res.Name = v.TemplateID
		}
		if method, _, ok := strings.Cut(strings.TrimLeft(v.Request, "\r\n "), " "); ok && isMethod(method) {
			res.Method = method
		}
		res.Status = statusOf(v.Response)
		out = append(out, res)
	}
	return out, sc.Err()
}

var cweRE = regexp.MustCompile(`(?i)cwe-(\d+)`)

// cwe accepts the classification as a string or a list and returns the
// first CWE in the spec's form.
func cwe(raw json.RawMessage) string {
	if m := cweRE.FindStringSubmatch(string(raw)); m != nil {
		return "CWE-" + m[1]
	}
	return ""
}

func isMethod(s string) bool {
	switch s {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}

// statusOf reads the status code from a raw response's first line.
func statusOf(raw string) int {
	line, _, _ := strings.Cut(strings.TrimLeft(raw, "\r\n "), "\n")
	fields := strings.Fields(line)
	if len(fields) >= 2 && strings.HasPrefix(fields[0], "HTTP/") {
		n, _ := strconv.Atoi(fields[1])
		return n
	}
	return 0
}

func pathOf(matched string) string {
	if u, err := url.Parse(matched); err == nil && strings.HasPrefix(u.Path, "/") {
		return u.Path
	}
	return "/"
}

// severityID maps Nuclei's severity to OCSF's 1 (informational) to 5 (critical).
func severityID(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	}
	return 1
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

// cleanEnv drops proxy settings inherited from the environment, so the tool
// has one way out: the proxy it is given explicitly.
func cleanEnv(env []string) []string {
	var out []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(name) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "HOME":
			continue
		}
		out = append(out, kv)
	}
	return out
}

// Timeout is the wall-clock limit an adapter binary should give a run.
func Timeout(k *pluginkit.Kit) time.Duration {
	return time.Duration(k.Job.Budget.MaxMinutes) * time.Minute
}
