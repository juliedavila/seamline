package sigv4

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// answerWith is a transport that answers every request itself.
type answerWith func(*http.Request) *http.Response

func (f answerWith) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

// Claim: the relative URI names the path asked for on the container
// credentials host, and no Authorization is sent with it.
func TestTheRelativeURIIsAskedForOnTheContainerCredentialsHost(t *testing.T) {
	var asked []string
	client := &http.Client{Transport: answerWith(func(r *http.Request) *http.Response {
		asked = append(asked, r.Method+" "+r.URL.String()+" Authorization="+r.Header.Get("Authorization"))
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r,
			Body: io.NopCloser(strings.NewReader(`{"AccessKeyId":"ASIATASK","SecretAccessKey":"s","Token":"t","Expiration":"2099-01-01T00:00:00Z"}`))}
	})}
	task := &Provider{HTTP: client, LookupEnv: lookup(map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN": "only-for-a-full-uri"})}
	c, err := task.Get(context.Background())
	if err != nil || c.AccessKeyID != "ASIATASK" {
		t.Fatalf("from the endpoint: %+v, %v", c, err)
	}
	if len(asked) != 1 || asked[0] != "GET http://169.254.170.2/v2/credentials/abc Authorization=" {
		t.Errorf("the endpoint was asked: %q", asked)
	}
}

// Claim: when a token file is named, its contents, trimmed, are sent as
// Authorization, in place of the token variable.
func TestATokenFileIsSentInPlaceOfTheTokenVariable(t *testing.T) {
	var sent []string
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = append(sent, r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"AccessKeyId":"ASIATASK","SecretAccessKey":"s","Token":"t","Expiration":"2099-01-01T00:00:00Z"}`)
	}))
	t.Cleanup(endpoint.Close)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("  token-from-the-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": endpoint.URL, "AWS_CONTAINER_AUTHORIZATION_TOKEN": "token-from-the-variable",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": file}
	if _, err := (&Provider{LookupEnv: lookup(vars)}).Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != "token-from-the-file" {
		t.Errorf("Authorization sent: %q", sent)
	}

	// A file that cannot be read is an error, not a fall back to the variable.
	vars["AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"] = file + "-missing"
	if _, err := (&Provider{LookupEnv: lookup(vars)}).Get(context.Background()); err == nil || len(sent) != 1 {
		t.Errorf("a missing token file: err %v, requests %d", err, len(sent))
	}
}
