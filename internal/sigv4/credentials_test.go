package sigv4

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func lookup(vars map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
}

// Claim: access keys in the environment are used as they are, and without
// them the container's credentials endpoint is asked, with its token, and
// its answer kept until it is close to expiry.
func TestCredentialsComeFromTheEnvironmentThenTheContainerEndpoint(t *testing.T) {
	calls, expiry := 0, time.Now().Add(time.Hour)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "container-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"AccessKeyId":"ASIA%d","SecretAccessKey":"s","Token":"t","Expiration":%q}`, calls, expiry.Format(time.RFC3339))
	}))
	t.Cleanup(endpoint.Close)

	static := &Provider{LookupEnv: lookup(map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s\n",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": endpoint.URL})}
	if c, err := static.Get(context.Background()); err != nil || c.AccessKeyID != "AKIA" || c.SecretAccessKey != "s" || calls != 0 {
		t.Errorf("keys in the environment: %+v, %v, endpoint calls %d", c, err, calls)
	}

	task := &Provider{LookupEnv: lookup(map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": endpoint.URL + "/v2/credentials/abc", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "container-token"})}
	first, err := task.Get(context.Background())
	if err != nil || first.AccessKeyID != "ASIA1" || first.SessionToken != "t" {
		t.Fatalf("from the endpoint: %+v, %v", first, err)
	}
	if again, _ := task.Get(context.Background()); again != first || calls != 1 {
		t.Errorf("fresh credentials were fetched again: %+v, calls %d", again, calls)
	}
	// Close to expiry, they are fetched again.
	expiry = time.Now().Add(time.Hour)
	task.expires = time.Now().Add(2 * time.Minute)
	if renewed, err := task.Get(context.Background()); err != nil || renewed.AccessKeyID != "ASIA2" {
		t.Errorf("near expiry: %+v, %v", renewed, err)
	}

	refused := &Provider{LookupEnv: lookup(map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": endpoint.URL, "AWS_CONTAINER_AUTHORIZATION_TOKEN": "wrong"})}
	if _, err := refused.Get(context.Background()); err == nil {
		t.Error("a refusal from the endpoint was taken as credentials")
	}
	if _, err := (&Provider{LookupEnv: lookup(nil)}).Get(context.Background()); err == nil {
		t.Error("credentials were found where there are none")
	}
}

// Claim: a caller-identity request is for one Region's STS address, signs
// its audience, carries the session token, and changes with the audience.
func TestACallerIdentityRequestSignsItsAudience(t *testing.T) {
	c := Credentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret", SessionToken: "session"}
	at := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	signed, err := PresignCallerIdentity(c, "eu-west-1", "broker-a", at, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(signed)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "https" || u.Host != "sts.eu-west-1.amazonaws.com" || u.Path != "/" {
		t.Errorf("address: %s", signed)
	}
	if q.Get("Action") != "GetCallerIdentity" || q.Get("X-Amz-SignedHeaders") != "host;x-seamline-audience" || q.Get("X-Amz-Security-Token") != "session" ||
		q.Get("X-Amz-Expires") != "60" || !strings.HasPrefix(q.Get("X-Amz-Credential"), "AKIAEXAMPLE/20261204/eu-west-1/sts/aws4_request") {
		t.Errorf("query: %v", q)
	}
	again, _ := PresignCallerIdentity(c, "eu-west-1", "broker-a", at, time.Minute)
	other, _ := PresignCallerIdentity(c, "eu-west-1", "broker-b", at, time.Minute)
	if again != signed || other == signed {
		t.Error("the signature must depend on the audience and on nothing unstated")
	}
	for name, bad := range map[string]func() (string, error){
		"no credentials":  func() (string, error) { return PresignCallerIdentity(Credentials{}, "eu-west-1", "a", at, time.Minute) },
		"no region":       func() (string, error) { return PresignCallerIdentity(c, "", "a", at, time.Minute) },
		"no audience":     func() (string, error) { return PresignCallerIdentity(c, "eu-west-1", "", at, time.Minute) },
		"a long lifetime": func() (string, error) { return PresignCallerIdentity(c, "eu-west-1", "a", at, time.Hour) },
		"a two-line audience": func() (string, error) {
			return PresignCallerIdentity(c, "eu-west-1", "a\nx-evil: 1", at, time.Minute)
		},
	} {
		if _, err := bad(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
