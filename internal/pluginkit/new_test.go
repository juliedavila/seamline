package pluginkit

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testCA is a certificate in PEM form, for tests that need one to trust.
func testCA(t *testing.T) []byte {
	t.Helper()
	signer := httptest.NewTLSServer(nil)
	t.Cleanup(signer.Close)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Certificate().Raw})
}

// servesCA answers the proxy's CA path with the given bytes.
func servesCA(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.seamline/ca.pem" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}
}

// rootsOf is the set of certificate authorities the Kit's requests trust.
func rootsOf(t *testing.T, k *Kit) *x509.CertPool {
	t.Helper()
	tr, ok := k.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the Kit's transport is a %T", k.client.Transport)
	}
	return tr.TLSClientConfig.RootCAs
}

// Claim: a plugin with no scope proxy, or one that is not a URL with a host,
// does not start. There is no fallback to a direct connection.
func TestAPluginWithoutAUsableProxyDoesNotStart(t *testing.T) {
	for proxy, want := range map[string]string{
		"":                   "SEAMLINE_PROXY is not set",
		"http://":            "not a valid URL",
		"proxy.example.test": "not a valid URL",
		"http://bad host/":   "not a valid URL",
		"/just/a/path":       "not a valid URL",
	} {
		work := filepath.Join(t.TempDir(), "work")
		k, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, 1), WorkDir: work, ProxyURL: proxy})
		if err == nil || k != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("proxy %q: got %v, want an error saying %q", proxy, err, want)
		}
		if _, err := os.Stat(work); !os.IsNotExist(err) {
			t.Errorf("proxy %q: a refused plugin still made its work directory (stat: %v)", proxy, err)
		}
	}
}

// Claim: a job file that is missing or is not JSON is refused, and the
// error says which.
func TestAJobThatCannotBeReadIsRefused(t *testing.T) {
	dir := t.TempDir()
	notJSON := filepath.Join(dir, "not-json")
	if err := os.WriteFile(notJSON, []byte("spec_version: 1.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		filepath.Join(dir, "missing.json"): "read job",
		notJSON:                            "job is not JSON",
	} {
		k, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: file, WorkDir: dir, ProxyURL: "http://j:t@127.0.0.1:1"})
		if err == nil || k != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("job %s: got %v, want an error saying %q", filepath.Base(file), err, want)
		}
	}
}

// Claim: the job a plugin reads is the job it runs: identity, target and
// budget come from the file.
func TestTheKitHoldsTheJobItRead(t *testing.T) {
	k := offlineKit(t)
	j := k.Job
	if j.JobID != "job-1" || j.Release.App != "orders-api" || j.Target.BaseURL != "http://app.example.test/" ||
		j.Profile != "release-fast" || j.Budget.MaxRequests != 10 || j.Budget.MaxMinutes != 1 {
		t.Errorf("job = %+v", j)
	}
	if k.Plugin != (Plugin{Name: "test", Version: "1"}) {
		t.Errorf("plugin = %+v", k.Plugin)
	}
	if k.WorkDir() != k.cfg.WorkDir || k.ProxyURL() != k.cfg.ProxyURL || !strings.Contains(k.ProxyURL(), "job-1:token@") {
		t.Errorf("WorkDir() = %q, ProxyURL() = %q", k.WorkDir(), k.ProxyURL())
	}
	if k.Requests() != 0 || k.Findings() != 0 {
		t.Errorf("a new Kit starts at %d requests and %d findings", k.Requests(), k.Findings())
	}
}

// Claim: starting a plugin empties the findings of an earlier run in the
// same work directory.
func TestANewRunStartsWithNoFindings(t *testing.T) {
	p := startProxy(t, nil, nil)
	work := t.TempDir()
	cfg := Config{JobFile: writeJob(t, 1), WorkDir: work, ProxyURL: p.URL()}
	first, err := New(Plugin{Name: "test", Version: "1"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Report(aFinding(), nil); err != nil {
		t.Fatal(err)
	}
	_ = first.out.Close()
	second, err := New(Plugin{Name: "test", Version: "1"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer second.out.Close()
	if n := len(findingLines(t, second)); n != 0 {
		t.Errorf("a new run began with %d findings from the last one", n)
	}
}

// Claim: a CA file that is missing or holds no certificate stops the plugin,
// and the error says which.
func TestACAFileThatCannotBeUsedIsRefused(t *testing.T) {
	p := startProxy(t, nil, nil)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{
		filepath.Join(dir, "missing.pem"): "read CA file",
		empty:                             "CA file holds no certificates",
	} {
		k, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, 1), WorkDir: t.TempDir(), ProxyURL: p.URL(), CAFile: file})
		if err == nil || k != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CA file %s: got %v, want an error saying %q", filepath.Base(file), err, want)
		}
	}
}

// Claim: a plugin given a CA file trusts the certificates in it and nothing
// else, and does not ask the proxy for another.
func TestAGivenCAFileIsTheOnlyTrust(t *testing.T) {
	ca := testCA(t)
	p := startProxy(t, nil, servesCA(testCA(t)))
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	k, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, 1), WorkDir: work, ProxyURL: p.URL(), CAFile: file})
	if err != nil {
		t.Fatal(err)
	}
	defer k.out.Close()

	want := x509.NewCertPool()
	want.AppendCertsFromPEM(ca)
	if !want.Equal(rootsOf(t, k)) {
		t.Error("the Kit does not trust exactly the certificates in its CA file")
	}
	if k.CAFile() != file {
		t.Errorf("CAFile() = %q, want the file that was given", k.CAFile())
	}
	if n := len(p.directTo("/.seamline/ca.pem")); n != 0 {
		t.Errorf("the proxy was asked for its CA %d times though a CA file was given", n)
	}
	if _, err := os.Stat(filepath.Join(work, "proxy-ca.pem")); !os.IsNotExist(err) {
		t.Errorf("a proxy CA file was written though a CA file was given (stat: %v)", err)
	}
}

// Claim: the proxy's CA is added to the system's roots, not put in their
// place, so a plugin still trusts what the system trusts.
func TestTheProxyCAIsAddedToTheSystemRoots(t *testing.T) {
	ca := testCA(t)
	p := startProxy(t, nil, servesCA(ca))
	k := newKit(t, p.URL(), 1)

	want, err := x509.SystemCertPool()
	if err != nil || want == nil {
		t.Skipf("this machine has no system roots to keep: %v", err)
	}
	want.AppendCertsFromPEM(ca)
	if !want.Equal(rootsOf(t, k)) {
		t.Error("the Kit's roots are not the system's roots plus the proxy's CA")
	}
	if n := len(p.directTo("/.seamline/ca.pem")); n != 1 {
		t.Errorf("the proxy was asked for its CA %d times, want once and directly", n)
	}
}

// Claim: when the proxy has no CA, or answers with something that is not a
// certificate, the plugin keeps the system's trust unchanged and has no CA
// file to hand on.
func TestAProxyAnswerThatIsNotACertificateIsNotTrusted(t *testing.T) {
	for name, direct := range map[string]http.HandlerFunc{
		"no CA":             nil,
		"not a certificate": servesCA([]byte("<html>not a certificate</html>")),
	} {
		p := startProxy(t, nil, direct)
		k := newKit(t, p.URL(), 1)
		if rootsOf(t, k) != nil {
			t.Errorf("%s: the Kit's roots were replaced", name)
		}
		if k.CAFile() != "" {
			t.Errorf("%s: CAFile() = %q", name, k.CAFile())
		}
		if _, err := os.Stat(filepath.Join(k.WorkDir(), "proxy-ca.pem")); !os.IsNotExist(err) {
			t.Errorf("%s: a proxy CA file was written (stat: %v)", name, err)
		}
	}
}

// Claim: a work directory that cannot be written stops the plugin with an
// error, with or without a proxy CA to save.
func TestAWorkDirectoryThatCannotBeWrittenStopsThePlugin(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	under := filepath.Join(blocker, "work")

	withCA := startProxy(t, nil, servesCA(testCA(t)))
	k, err := New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, 1), WorkDir: under, ProxyURL: withCA.URL()})
	if err == nil || k != nil || !strings.Contains(err.Error(), "write the proxy's CA certificate") {
		t.Errorf("work directory under a file, proxy with a CA: got %v", err)
	}

	noCA := startProxy(t, nil, nil)
	k, err = New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, 1), WorkDir: under, ProxyURL: noCA.URL()})
	if err == nil || k != nil {
		t.Errorf("work directory under a file, proxy without a CA: got %v", err)
	}

	// The CA file's place is taken by a directory.
	work := t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "proxy-ca.pem"), 0o755); err != nil {
		t.Fatal(err)
	}
	k, err = New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, 1), WorkDir: work, ProxyURL: withCA.URL()})
	if err == nil || k != nil || !strings.Contains(err.Error(), "write the proxy's CA certificate") {
		t.Errorf("proxy CA file blocked by a directory: got %v", err)
	}

	// The findings file's place is taken by a directory.
	work = t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "out", "findings.jsonl"), 0o755); err != nil {
		t.Fatal(err)
	}
	k, err = New(Plugin{Name: "test", Version: "1"}, Config{JobFile: writeJob(t, 1), WorkDir: work, ProxyURL: noCA.URL()})
	if err == nil || k != nil {
		t.Errorf("findings file blocked by a directory: got %v", err)
	}
}

// Claim: a request to a target is given up after thirty seconds.
func TestARequestToATargetHasAThirtySecondLimit(t *testing.T) {
	k := offlineKit(t)
	if k.client.Timeout != 30*time.Second {
		t.Errorf("the Kit's request limit is %v, want 30s", k.client.Timeout)
	}
}

// Claim: the plugin contract's environment variables say where the job,
// work directory, proxy and CA file are; the work directory defaults to
// /work and the job to job.json inside the work directory.
func TestConfigComesFromTheEnvironment(t *testing.T) {
	set := func(work, job, proxy, ca string) {
		t.Setenv("SEAMLINE_WORK", work)
		t.Setenv("SEAMLINE_JOB", job)
		t.Setenv("SEAMLINE_PROXY", proxy)
		t.Setenv("SEAMLINE_CA_FILE", ca)
	}
	set("", "", "", "")
	if got, want := ConfigFromEnv(), (Config{JobFile: filepath.Join("/work", "job.json"), WorkDir: "/work"}); got != want {
		t.Errorf("with nothing set: %+v, want %+v", got, want)
	}
	set("/scratch", "", "http://j:t@proxy.example.test:8080", "/certs/ca.pem")
	want := Config{JobFile: filepath.Join("/scratch", "job.json"), WorkDir: "/scratch", ProxyURL: "http://j:t@proxy.example.test:8080", CAFile: "/certs/ca.pem"}
	if got := ConfigFromEnv(); got != want {
		t.Errorf("with a work directory set: %+v, want %+v", got, want)
	}
	set("/scratch", "/jobs/one.json", "", "")
	if got, want := ConfigFromEnv(), (Config{JobFile: "/jobs/one.json", WorkDir: "/scratch"}); got != want {
		t.Errorf("with a job file set: %+v, want %+v", got, want)
	}
}
