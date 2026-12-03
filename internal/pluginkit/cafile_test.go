package pluginkit

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// Claim: when the proxy intercepts TLS, a plugin that runs an upstream tool
// has the proxy's CA certificate as a file to hand to it.
func TestTheProxyCAIsAFileForUpstreamTools(t *testing.T) {
	signer := httptest.NewTLSServer(nil)
	defer signer.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Certificate().Raw})
	intercepting := true
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.seamline/ca.pem" && intercepting {
			_, _ = w.Write(ca)
			return
		}
		http.NotFound(w, r)
	}))
	defer proxy.Close()
	px, _ := url.Parse(proxy.URL)
	px.User = url.UserPassword("job-1", "token")

	newKit := func() *Kit {
		t.Helper()
		// The job file lives elsewhere and the work directory does not
		// exist yet, as in the local stack.
		work := filepath.Join(t.TempDir(), "work")
		job := filepath.Join(t.TempDir(), "job.json")
		raw := `{"spec_version":"0.1","job_id":"job-1","release":{"app":"orders-api","version":"1","commit":"0000000","env":"staging"},` +
			`"target":{"base_url":"https://orders.example.test"},"personas":[],"profile":"release-fast","budget":{"max_requests":10,"max_minutes":1}}`
		if err := os.WriteFile(job, []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		k, err := New(Plugin{Name: "test", Version: "0"}, Config{JobFile: job, WorkDir: work, ProxyURL: px.String()})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}

	k := newKit()
	got, err := os.ReadFile(k.CAFile())
	if err != nil || string(got) != string(ca) {
		t.Fatalf("CAFile() = %q: %v", k.CAFile(), err)
	}
	// It is not part of the plugin's output.
	if filepath.Dir(k.CAFile()) == k.outDir {
		t.Error("the certificate was written into the output directory")
	}

	// A proxy that does not intercept has no certificate to hand over.
	intercepting = false
	if k := newKit(); k.CAFile() != "" {
		t.Errorf("CAFile() = %q with no interception", k.CAFile())
	}
}
