// Package pluginkit is the small runtime every Seamline plugin shares. It
// reads the job, talks to targets only through the scope proxy, and writes
// findings that validate against the spec.
package pluginkit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juliedavila/seamline/internal/redact"
	"github.com/juliedavila/seamline/internal/spec"
)

// PersonaHeader selects the persona whose session the scope proxy attaches.
const PersonaHeader = "X-Seamline-Persona"

// Exit codes of the plugin contract.
const (
	ExitComplete = 0
	ExitFailed   = 1
	ExitPartial  = 2
)

// ErrBudget is returned when the job's request budget is spent.
var ErrBudget = errors.New("request budget exhausted")

const maxBody = 1 << 20 // bytes of a response body a plugin keeps

// Job mirrors spec/job.schema.json.
type Job struct {
	SpecVersion string `json:"spec_version"`
	JobID       string `json:"job_id"`
	Release     struct {
		App     string `json:"app"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
		Env     string `json:"env"`
	} `json:"release"`
	Target struct {
		BaseURL string `json:"base_url"`
		OpenAPI string `json:"openapi"`
	} `json:"target"`
	Personas []string `json:"personas"`
	// PersonaIdentities says who each persona is to the app, when the
	// registry gives it.
	PersonaIdentities map[string]string `json:"persona_identities,omitempty"`
	Profile           string            `json:"profile"`
	Budget            struct {
		MaxRequests int64 `json:"max_requests"`
		MaxMinutes  int   `json:"max_minutes"`
	} `json:"budget"`
}

// Plugin identifies the plugin in every finding it reports.
type Plugin struct {
	Name    string
	Version string
}

// Config says where a plugin finds its inputs and puts its outputs.
type Config struct {
	JobFile  string // path to job.json
	WorkDir  string // outputs go to WorkDir/out
	ProxyURL string // scope proxy, including the job ID and token
	CAFile   string // optional: the proxy's interception CA certificate
}

// ConfigFromEnv reads the plugin contract's environment variables.
func ConfigFromEnv() Config {
	work := os.Getenv("SEAMLINE_WORK")
	if work == "" {
		work = "/work"
	}
	job := os.Getenv("SEAMLINE_JOB")
	if job == "" {
		job = filepath.Join(work, "job.json")
	}
	return Config{JobFile: job, WorkDir: work, ProxyURL: os.Getenv("SEAMLINE_PROXY"), CAFile: os.Getenv("SEAMLINE_CA_FILE")}
}

// Kit is a plugin's handle on its job.
type Kit struct {
	Job    Job
	Plugin Plugin

	client   *http.Client
	cfg      Config
	proxy    *url.URL
	outDir   string
	requests atomic.Int64

	mu       sync.Mutex
	findings int
	out      *os.File
}

// New validates the job and prepares the output directory.
func New(plugin Plugin, cfg Config) (*Kit, error) {
	raw, err := readJob(cfg.JobFile)
	if err != nil {
		return nil, err
	}
	k := &Kit{Plugin: plugin, cfg: cfg, outDir: filepath.Join(cfg.WorkDir, "out")}
	if err := json.Unmarshal(raw, &k.Job); err != nil {
		return nil, err
	}

	// A plugin has exactly one way out. There is no fallback to a direct
	// connection, and loopback targets are not exempt.
	if cfg.ProxyURL == "" {
		return nil, errors.New("SEAMLINE_PROXY is not set: plugins reach targets only through the scope proxy")
	}
	proxyURL, err := url.Parse(cfg.ProxyURL)
	if err != nil || proxyURL.Host == "" {
		return nil, errors.New("SEAMLINE_PROXY is not a valid URL")
	}
	k.proxy = proxyURL
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if cfg.CAFile != "" {
		pool, err := caFilePool(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig.RootCAs = pool
	} else if pem := proxyCA(proxyURL); pem != nil {
		// No CA file was given, so ask the proxy for its interception CA.
		// The proxy is the plugin's only neighbour and already sees every
		// request, so trusting its certificate adds nothing it could not do;
		// and the CA is name-constrained to the hosts it intercepts.
		if err := k.trustProxyCA(tr, pem); err != nil {
			return nil, err
		}
	}
	k.client = &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
		// Redirects are reported, not followed: the plugin decides, and each
		// request it then makes is checked by the proxy like any other.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	if err := os.MkdirAll(filepath.Join(k.outDir, "evidence"), 0o755); err != nil {
		return nil, err
	}
	k.out, err = os.OpenFile(filepath.Join(k.outDir, "findings.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	return k, nil
}

// readJob reads the job file and checks it against the spec.
func readJob(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read job: %w", err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("job is not JSON: %w", err)
	}
	if problems, err := spec.ValidateNamedAsReader("job", doc); err != nil {
		return nil, err
	} else if len(problems) > 0 {
		return nil, fmt.Errorf("job does not match the spec: %s", strings.Join(problems, "; "))
	}
	return raw, nil
}

// caFilePool reads the certificates in a CA file into a pool of their own.
func caFilePool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA file holds no certificates")
	}
	return pool, nil
}

// trustProxyCA adds the proxy's interception CA to the system's roots for
// the transport, and saves it as a file in the work directory.
func (k *Kit) trustProxyCA(tr *http.Transport, pem []byte) error {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil
	}
	tr.TLSClientConfig.RootCAs = pool
	// An upstream tool makes its own connections and needs the
	// certificate as a file. Without this, a tool that verifies
	// TLS could not reach an intercepted target at all.
	file := filepath.Join(k.cfg.WorkDir, "proxy-ca.pem")
	// The work directory may not exist yet: it is created with
	// the output directory, further down.
	if err := os.MkdirAll(k.cfg.WorkDir, 0o755); err != nil {
		return fmt.Errorf("write the proxy's CA certificate: %w", err)
	}
	if err := os.WriteFile(file, pem, 0o644); err != nil {
		return fmt.Errorf("write the proxy's CA certificate: %w", err)
	}
	k.cfg.CAFile = file
	return nil
}

// Response is what a plugin sees of a target's answer.
type Response struct {
	Status      int
	Header      http.Header
	Body        []byte
	BlockReason string // set when the scope proxy refused the request
}

// The time limits on the kit's own calls are variables so a test can see
// that each call gives up: a plugin that waits forever holds its whole run.
var (
	caFetchLimit = 5 * time.Second
	serviceLimit = 3 * time.Minute
	statsLimit   = 10 * time.Second
)

// proxyCA fetches the proxy's interception CA certificate, or returns nil
// if the proxy has none or cannot be asked.
func proxyCA(proxy *url.URL) []byte {
	direct := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: caFetchLimit}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+proxy.Host+"/.seamline/ca.pem", nil)
	if err != nil {
		return nil
	}
	resp, err := direct.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	pem, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil
	}
	return pem
}

// Service calls a harness service, such as a model API, through the scope
// proxy. The proxy attaches the service's credential, so none is passed
// here, and it allows only the methods and paths the service is configured
// for. Service calls have their own budget, kept by the proxy.
func (k *Kit) Service(ctx context.Context, method, target string, headers map[string]string, body []byte) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	// A model can take much longer to answer than a target should.
	slow := *k.client
	slow.Timeout = serviceLimit
	resp, err := slow.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: respBody, BlockReason: resp.Header.Get("X-Seamline-Block-Reason")}, nil
}

// OK reports a 2xx answer from the target.
func (r *Response) OK() bool { return r.Status >= 200 && r.Status < 300 && r.BlockReason == "" }

// Get requests path (relative to the job's base URL) as persona. An empty
// persona sends the request unauthenticated.
func (k *Kit) Get(ctx context.Context, persona, path string) (*Response, error) {
	return k.do(ctx, http.MethodGet, strings.TrimRight(k.Job.Target.BaseURL, "/")+path, persona, "", nil)
}

// Send makes a request with a body. Adapters use it to replay a request an
// upstream tool reported, so a finding is confirmed before it is filed.
func (k *Kit) Send(ctx context.Context, method, path, persona, contentType string, body []byte) (*Response, error) {
	return k.do(ctx, method, strings.TrimRight(k.Job.Target.BaseURL, "/")+path, persona, contentType, body)
}

// ProxyURL is the scope proxy URL, for adapters that run an upstream tool.
func (k *Kit) ProxyURL() string { return k.cfg.ProxyURL }

// CAFile is the proxy's interception CA certificate file, if any: the one
// the plugin was given, or else the one fetched from the proxy.
func (k *Kit) CAFile() string { return k.cfg.CAFile }

// WorkDir is the plugin's writable work directory.
func (k *Kit) WorkDir() string { return k.cfg.WorkDir }

// ProxyStats is the scope proxy's own count for this job. Adapters use it
// because an upstream tool's requests do not pass through the Kit.
type ProxyStats struct {
	Requests int64 `json:"requests"`
	Personas map[string]struct {
		Authenticated int64 `json:"authenticated"`
		Rejected      int64 `json:"rejected"`
		Other         int64 `json:"other"`
	} `json:"personas"`
	// ServiceRequests counts calls to services such as a model API, and
	// ServiceRedactions what the proxy itself had to remove from them.
	ServiceRequests   int64 `json:"service_requests"`
	ServiceRedactions int64 `json:"service_redactions"`
}

// ProxyStats asks the scope proxy how many requests this job has made and
// how each persona's requests were answered.
func (k *Kit) ProxyStats(ctx context.Context) (ProxyStats, error) {
	var st ProxyStats
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+k.proxy.Host+"/.seamline/stats", nil)
	if err != nil {
		return st, err
	}
	pass, _ := k.proxy.User.Password()
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(k.proxy.User.Username()+":"+pass)))
	// This request is addressed to the proxy itself, so it is sent directly.
	direct := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: statsLimit}
	resp, err := direct.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return st, fmt.Errorf("proxy stats: status %d", resp.StatusCode)
	}
	return st, json.NewDecoder(resp.Body).Decode(&st)
}

func (k *Kit) do(ctx context.Context, method, target, persona, contentType string, body []byte) (*Response, error) {
	if n := k.requests.Add(1); k.Job.Budget.MaxRequests > 0 && n > k.Job.Budget.MaxRequests {
		k.requests.Add(-1)
		return nil, ErrBudget
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, err
	}
	if persona != "" {
		req.Header.Set(PersonaHeader, persona)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	reason := resp.Header.Get("X-Seamline-Block-Reason")
	if reason == "budget_exhausted" {
		return nil, ErrBudget
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: respBody, BlockReason: reason}, nil
}

// Requests is how many requests the plugin has made.
func (k *Kit) Requests() int64 { return k.requests.Load() }

// Findings is how many findings the plugin has reported.
func (k *Kit) Findings() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.findings
}

// Finding is what a plugin knows about one flaw. Report turns it into a
// spec-valid line of findings.jsonl.
type Finding struct {
	Check         string // stable name of the check, part of the fingerprint
	Title         string
	Description   string
	Severity      int // OCSF: 1 informational to 5 critical
	Weakness      string
	CWE           string // "CWE-639"; may be empty when a tool gives none
	Method        string
	Path          string // path template, e.g. /orders/{id}
	Parameter     string
	Persona       string // persona the flaw was reached as
	Authenticated bool
	Confirmed     bool
}

// Fingerprint is the finding's stable identity across runs and releases.
func (k *Kit) Fingerprint(f Finding) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		k.Job.Release.App, k.Plugin.Name, f.Check, f.Method, f.Path, f.Parameter,
	}, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// Report validates and writes one finding with its evidence files. Evidence
// keys are file names; they are stored under out/evidence/<fingerprint>/.
func (k *Kit) Report(f Finding, evidence map[string][]byte) error {
	uid := k.Fingerprint(f)
	// A title and a description are a plugin's own words, and a plugin may
	// quote the application in them. They get the same treatment as evidence.
	f.Title, f.Description = redact.Text(f.Title), redact.Text(f.Description)
	var names []any
	for name := range evidence {
		if name != filepath.Base(name) || name == "." || name == ".." {
			return fmt.Errorf("evidence name %q must be a plain file name", name)
		}
		names = append(names, uid+"/"+name)
	}
	// The correlation key leads with the weakness class so consumers can
	// merge one flaw reported by several plugins. Without a CWE the check
	// name stands in.
	class, vuln := f.CWE, map[string]any{"title": f.Weakness}
	if class == "" {
		class = f.Check
	} else {
		vuln["cwe"] = map[string]any{"uid": f.CWE}
	}
	seamline := map[string]any{
		"job_id":          k.Job.JobID,
		"plugin":          map[string]any{"name": k.Plugin.Name, "version": k.Plugin.Version},
		"profile":         k.Job.Profile,
		"correlation_key": class + "|" + f.Method + " " + f.Path + "|" + f.Parameter,
		"endpoint":        map[string]any{"method": f.Method, "path": f.Path, "parameter": f.Parameter},
		"auth_proof":      map[string]any{"authenticated": f.Authenticated, "persona": f.Persona},
		"confirmed":       f.Confirmed,
	}
	if len(names) > 0 {
		seamline["evidence"] = names
	}
	doc := map[string]any{
		"class_uid":       float64(2002),
		"activity_id":     float64(1),
		"severity_id":     float64(f.Severity),
		"time":            float64(time.Now().UnixMilli()),
		"finding_info":    map[string]any{"uid": uid, "title": f.Title, "desc": f.Description},
		"vulnerabilities": []any{vuln},
		"resources":       []any{map[string]any{"name": k.Job.Release.App, "type": "application"}},
		"unmapped":        map[string]any{"seamline": seamline},
	}
	if problems, err := spec.ValidateNamed("finding", doc); err != nil {
		return err
	} else if len(problems) > 0 {
		return fmt.Errorf("finding does not match the spec: %s", strings.Join(problems, "; "))
	}
	line, err := json.Marshal(doc)
	if err != nil {
		return err
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	if len(evidence) > 0 {
		dir := filepath.Join(k.outDir, "evidence", uid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		for name, data := range evidence {
			// Evidence is kept and shipped. Whatever looks like a secret or
			// personal data is replaced with a marker first, for every
			// plugin, so the findings store does not collect each app's leaks.
			data = []byte(redact.Text(string(data)))
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
				return err
			}
		}
	}
	if _, err := k.out.Write(append(line, '\n')); err != nil {
		return err
	}
	k.findings++
	return nil
}

// Finish writes summary.json, prints the summary and closes the outputs.
func (k *Kit) Finish(summary any) error {
	data, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(k.outDir, "summary.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Println(string(data))
	return k.out.Close()
}
