package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// Claim: a private CA can be given to the proxy as a file or through the
// environment, and either way a target signed by it then verifies.
func TestUpstreamRootsFromAFileOrTheEnvironment(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, ca, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_UPSTREAM_CA", string(ca))

	for _, ref := range []string{file, "env:TEST_UPSTREAM_CA"} {
		pool, err := UpstreamRoots(ref)
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		resp, err := client.Get(target.URL)
		if err != nil {
			t.Fatalf("%s: the target did not verify: %v", ref, err)
		}
		resp.Body.Close()
	}
	// Without it, the same target is refused.
	sys, _ := x509.SystemCertPool()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: sys}}}
	if resp, err := client.Get(target.URL); err == nil {
		resp.Body.Close()
		t.Fatal("the target verified without its CA")
	}

	t.Setenv("TEST_NOT_A_CERT", "not a certificate")
	for _, ref := range []string{"env:TEST_NOT_A_CERT", "env:TEST_UNSET_CA", filepath.Join(t.TempDir(), "missing.pem")} {
		if _, err := UpstreamRoots(ref); err == nil {
			t.Errorf("%s: accepted", ref)
		}
	}
}
