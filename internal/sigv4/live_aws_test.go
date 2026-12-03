package sigv4

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Presigned URLs against S3 itself. Skipped unless these are set, with AWS
// credentials in the environment:
//
//	SEAMLINE_LIVE_REGION     the bucket's region
//	SEAMLINE_LIVE_S3_BUCKET  a bucket the test may write under seamline-live-test/
func TestPresignedURLsAgainstS3(t *testing.T) {
	region, bucket := os.Getenv("SEAMLINE_LIVE_REGION"), os.Getenv("SEAMLINE_LIVE_S3_BUCKET")
	if region == "" || bucket == "" {
		t.Skip("set SEAMLINE_LIVE_REGION and SEAMLINE_LIVE_S3_BUCKET to run against AWS")
	}
	// The same way the ECS runner gets them.
	raw, err := exec.Command("aws", "configure", "export-credentials", "--format", "process").Output()
	if err != nil {
		t.Fatalf("export-credentials: %v", err)
	}
	var c struct{ AccessKeyId, SecretAccessKey, SessionToken string }
	if err := json.Unmarshal(raw, &c); err != nil || c.AccessKeyId == "" {
		t.Fatalf("credentials: %v", err)
	}
	creds := Credentials{AccessKeyID: c.AccessKeyId, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}
	store := S3{Region: region, Bucket: bucket}
	// A key with characters that need encoding, as a job path can have.
	key := "seamline-live-test/jobs/r20261202t101500-0123456789ab/out file+1.tgz"
	body := []byte("presigned upload " + time.Now().UTC().Format(time.RFC3339Nano))

	do := func(method, url string, payload []byte) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, url, bytes.NewReader(payload))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, got
	}
	put, err := Presign(creds, store, http.MethodPut, key, time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if status, out := do(http.MethodPut, put, body); status != http.StatusOK {
		t.Fatalf("upload: %d %s", status, out)
	}
	get, _ := Presign(creds, store, http.MethodGet, key, time.Now(), 5*time.Minute)
	if status, out := do(http.MethodGet, get, nil); status != http.StatusOK || !bytes.Equal(out, body) {
		t.Fatalf("download: %d %q", status, out)
	}
	// A URL allows its one method on its one object, and stops working.
	if status, _ := do(http.MethodPut, get, body); status != http.StatusForbidden {
		t.Errorf("a download URL accepted an upload: %d", status)
	}
	if status, _ := do(http.MethodGet, put, nil); status != http.StatusForbidden {
		t.Errorf("an upload URL allowed a download: %d", status)
	}
	other, _ := Presign(creds, store, http.MethodGet, key+".other", time.Now(), 5*time.Minute)
	if status, _ := do(http.MethodGet, other, nil); status == http.StatusOK {
		t.Errorf("a URL for another object returned this one")
	}
	expired, _ := Presign(creds, store, http.MethodGet, key, time.Now().Add(-10*time.Minute), time.Minute)
	if status, _ := do(http.MethodGet, expired, nil); status != http.StatusForbidden {
		t.Errorf("an expired URL still works: %d", status)
	}
}
