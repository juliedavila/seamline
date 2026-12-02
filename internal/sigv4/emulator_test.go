package sigv4

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestPresignedURLsAgainstAnEmulator checks that an S3 implementation this
// project did not write accepts the URLs this package signs. It runs only
// when SEAMLINE_S3_ENDPOINT names a local emulator and the AWS CLI is
// already pointed at it (see .github/workflows/aws-emulator-spike.yml).
func TestPresignedURLsAgainstAnEmulator(t *testing.T) {
	endpoint := os.Getenv("SEAMLINE_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("SEAMLINE_S3_ENDPOINT is not set")
	}
	out, err := exec.Command("aws", "configure", "export-credentials", "--format", "process").Output()
	if err != nil {
		t.Fatalf("aws configure export-credentials: %v", err)
	}
	var c struct{ AccessKeyId, SecretAccessKey, SessionToken string }
	if err := json.Unmarshal(out, &c); err != nil || c.AccessKeyId == "" {
		t.Fatalf("no credentials from the AWS CLI: %v", err)
	}
	creds := Credentials{AccessKeyID: c.AccessKeyId, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}

	client := http.DefaultClient
	if ca := os.Getenv("AWS_CA_BUNDLE"); ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	}
	bucket := "seamline-presign-" + strings.ToLower(time.Now().Format("150405"))
	if msg, err := exec.Command("aws", "s3api", "create-bucket", "--bucket", bucket).CombinedOutput(); err != nil {
		t.Fatalf("create-bucket: %v\n%s", err, msg)
	}
	store := S3{Region: os.Getenv("AWS_REGION"), Bucket: bucket, Endpoint: endpoint}
	do := func(method, u string, body []byte) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, u, bytes.NewReader(body))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, got
	}
	want := []byte(`{"job_id":"emulator-check"}`)
	put, err := Presign(creds, store, http.MethodPut, "runs/r1/out.tgz", time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if status, body := do(http.MethodPut, put, want); status != http.StatusOK {
		t.Fatalf("PUT with a presigned URL: HTTP %d\n%s", status, body)
	}
	get, err := Presign(creds, store, http.MethodGet, "runs/r1/out.tgz", time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	status, got := do(http.MethodGet, get, nil)
	if status != http.StatusOK || !bytes.Equal(got, want) {
		t.Fatalf("GET with a presigned URL: HTTP %d, body %q", status, got)
	}

	// What follows is reported, not required: it shows how much of S3's
	// checking the emulator does, which decides how far its "yes" can be
	// trusted.
	report := func(name string, status int) {
		verdict := "REJECTED, as S3 would"
		if status == http.StatusOK {
			verdict = "ACCEPTED: the emulator does not check this"
		}
		t.Logf("emulator-check %-46s HTTP %d  %s", name, status, verdict)
	}
	status, _ = do(http.MethodPut, get, want)
	report("a GET URL used for a PUT", status)
	status, _ = do(http.MethodGet, strings.Replace(get, "runs/r1/out.tgz", "runs/r2/out.tgz", 1), nil)
	report("a URL for one object used for another", status)
	tampered := get[:len(get)-4] + "0000"
	status, _ = do(http.MethodGet, tampered, nil)
	report("a URL with a changed signature", status)
	expired, _ := Presign(creds, store, http.MethodGet, "runs/r1/out.tgz", time.Now().Add(-time.Hour), time.Minute)
	status, _ = do(http.MethodGet, expired, nil)
	report("an expired URL", status)
}
