package sigv4

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// The example from AWS's documentation, "Authenticating Requests: Using
// Query Parameters (AWS Signature Version 4)". Matching its signature shows
// the signing is right without calling AWS.
func TestPresignMatchesThePublishedExample(t *testing.T) {
	creds := Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	got, err := Presign(creds, S3{Region: "us-east-1", Bucket: "examplebucket"}, "GET", "test.txt", at, 86400*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host" +
		"&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestPresignShape(t *testing.T) {
	creds := Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret", SessionToken: "tok/en+with=chars"}
	s3 := S3{Region: "eu-west-1", Bucket: "seamline-runs"}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	get, err := Presign(creds, s3, "GET", "runs/r1-nuclei/in/job file.json", at, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(get)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "seamline-runs.s3.eu-west-1.amazonaws.com" || u.EscapedPath() != "/runs/r1-nuclei/in/job%20file.json" {
		t.Fatalf("url %s", get)
	}
	q := u.Query()
	if q.Get("X-Amz-Expires") != "600" || q.Get("X-Amz-Security-Token") != creds.SessionToken || len(q.Get("X-Amz-Signature")) != 64 {
		t.Fatalf("query %v", q)
	}
	// The method is part of what is signed: a GET URL is not a PUT URL.
	put, _ := Presign(creds, s3, "PUT", "runs/r1-nuclei/in/job file.json", at, 10*time.Minute)
	if put == get || strings.Contains(put, creds.SecretAccessKey) {
		t.Fatal("PUT and GET share a signature, or the secret leaked")
	}
	// So are the key and the time.
	other, _ := Presign(creds, s3, "GET", "runs/r2-nuclei/in/job.json", at, 10*time.Minute)
	later, _ := Presign(creds, s3, "GET", "runs/r1-nuclei/in/job file.json", at.Add(time.Second), 10*time.Minute)
	if sig(other) == sig(get) || sig(later) == sig(get) {
		t.Fatal("signature does not depend on key or time")
	}
	// An endpoint override puts the bucket in the path.
	local, _ := Presign(creds, S3{Region: "eu-west-1", Bucket: "b", Endpoint: "http://127.0.0.1:9000"}, "PUT", "k/out.tgz", at, time.Minute)
	if !strings.HasPrefix(local, "http://127.0.0.1:9000/b/k/out.tgz?") {
		t.Fatalf("endpoint url %s", local)
	}
}

func sig(u string) string { return u[strings.LastIndex(u, "X-Amz-Signature="):] }

func TestPresignRefusesBadInput(t *testing.T) {
	creds := Credentials{AccessKeyID: "a", SecretAccessKey: "s"}
	s3 := S3{Region: "us-east-1", Bucket: "b"}
	now := time.Now()
	for name, f := range map[string]func() (string, error){
		"no credentials": func() (string, error) { return Presign(Credentials{}, s3, "GET", "k", now, time.Minute) },
		"no bucket":      func() (string, error) { return Presign(creds, S3{Region: "us-east-1"}, "GET", "k", now, time.Minute) },
		"DELETE":         func() (string, error) { return Presign(creds, s3, "DELETE", "k", now, time.Minute) },
		"empty key":      func() (string, error) { return Presign(creds, s3, "GET", "", now, time.Minute) },
		"too long":       func() (string, error) { return Presign(creds, s3, "GET", "k", now, 8*24*time.Hour) },
		"no lifetime":    func() (string, error) { return Presign(creds, s3, "GET", "k", now, 0) },
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
