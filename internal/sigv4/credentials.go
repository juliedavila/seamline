package sigv4

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Provider finds the AWS credentials of the workload it runs in, the way
// the AWS SDKs do, for a program that carries no AWS CLI: first the
// environment (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN),
// then the container credentials endpoint an ECS task is given
// (AWS_CONTAINER_CREDENTIALS_RELATIVE_URI or AWS_CONTAINER_CREDENTIALS_FULL_URI).
// Credentials from the endpoint are kept until shortly before they expire.
type Provider struct {
	// LookupEnv reads the environment. Nil means os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// HTTP calls the container endpoint. Nil means a client with a five
	// second timeout that uses no proxy.
	HTTP *http.Client

	mu      sync.Mutex
	cached  Credentials
	expires time.Time
}

// ecsCredentialsHost is where an ECS task finds its role's credentials.
const ecsCredentialsHost = "http://169.254.170.2"

// Get returns current credentials.
func (p *Provider) Get(ctx context.Context) (Credentials, error) {
	if id, secret := p.env("AWS_ACCESS_KEY_ID"), p.env("AWS_SECRET_ACCESS_KEY"); id != "" && secret != "" {
		return Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: p.env("AWS_SESSION_TOKEN")}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cached.AccessKeyID != "" && time.Until(p.expires) > 5*time.Minute {
		return p.cached, nil
	}
	endpoint, auth, err := p.containerEndpoint()
	if err != nil {
		return Credentials{}, err
	}
	creds, expires, err := p.fetch(ctx, endpoint, auth)
	if err != nil {
		return Credentials{}, err
	}
	p.cached = creds
	p.expires = expires
	return p.cached, nil
}

// env reads one environment variable, without surrounding space.
func (p *Provider) env(k string) string {
	lookup := p.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	v, _ := lookup(k)
	return strings.TrimSpace(v)
}

// containerEndpoint returns the container credentials endpoint named in
// the environment, and the Authorization value to send to it, if any.
func (p *Provider) containerEndpoint() (endpoint, auth string, err error) {
	switch rel, full := p.env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"), p.env("AWS_CONTAINER_CREDENTIALS_FULL_URI"); {
	case rel != "":
		return ecsCredentialsHost + rel, "", nil
	case full != "":
		u, err := url.Parse(full)
		if err != nil || u.Host == "" {
			return "", "", errors.New("AWS_CONTAINER_CREDENTIALS_FULL_URI is not a URL")
		}
		auth = p.env("AWS_CONTAINER_AUTHORIZATION_TOKEN")
		if file := p.env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); file != "" {
			b, err := os.ReadFile(file)
			if err != nil {
				return "", "", fmt.Errorf("container authorization token: %w", err)
			}
			auth = strings.TrimSpace(string(b))
		}
		return full, auth, nil
	default:
		return "", "", errors.New("no AWS credentials: neither access keys nor a container credentials endpoint are in the environment")
	}
}

// fetch asks the container credentials endpoint for credentials and
// returns them with the time they expire.
func (p *Provider) fetch(ctx context.Context, endpoint, auth string) (Credentials, time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	client := p.HTTP
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("container credentials endpoint: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Credentials{}, time.Time{}, fmt.Errorf("container credentials endpoint answered status %d", resp.StatusCode)
	}
	var out struct {
		AccessKeyID     string    `json:"AccessKeyId"`
		SecretAccessKey string    `json:"SecretAccessKey"`
		Token           string    `json:"Token"`
		Expiration      time.Time `json:"Expiration"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil || out.AccessKeyID == "" || out.SecretAccessKey == "" {
		return Credentials{}, time.Time{}, errors.New("container credentials endpoint returned no credentials")
	}
	return Credentials{AccessKeyID: out.AccessKeyID, SecretAccessKey: out.SecretAccessKey, SessionToken: out.Token}, out.Expiration, nil
}
