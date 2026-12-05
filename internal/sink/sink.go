// Package sink sends a finished run somewhere central: an S3 bucket, a
// webhook, an SQS queue. A run directory on one machine is a record nobody
// else can query; a sink makes results data that other systems consume.
//
// Findings carry a stable fingerprint (finding_info.uid) and a correlation
// key, so a consumer can upsert on them and see one flaw across releases
// rather than a new row per scan.
package sink

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is one sink in the harness registry.
type Config struct {
	// Kind is "s3", "webhook" or "sqs".
	Kind string `json:"kind"`
	// Optional, when true, lets a run stand even if this sink fails. By
	// default a result that could not be recorded makes the run an error.
	Optional bool `json:"optional,omitempty"`

	// s3: the run's files are stored under
	// PREFIX/app=APP/env=ENV/date=YYYY-MM-DD/run=RUN_ID/.
	Bucket string `json:"bucket,omitempty"`
	Prefix string `json:"prefix,omitempty"`
	// IncludeEvidence also stores each plugin's evidence files. They hold
	// requests and responses from the app under test; store them only where
	// that data may live.
	IncludeEvidence bool `json:"include_evidence,omitempty"`

	// webhook: the event is POSTed as JSON, signed with HMAC-SHA256 using
	// the secret in the environment variable SecretEnv.
	URL       string `json:"url,omitempty"`
	SecretEnv string `json:"secret_env,omitempty"`

	// sqs: the event is sent as the message body.
	QueueURL string `json:"queue_url,omitempty"`

	// Region is the AWS region, for s3 and sqs.
	Region string `json:"region,omitempty"`
}

// Validate reports the first problem in a sink's configuration.
func (c Config) Validate() error {
	switch c.Kind {
	case "s3":
		if c.Bucket == "" || c.Region == "" {
			return errors.New("sink s3: bucket and region are required")
		}
	case "webhook":
		if !strings.HasPrefix(c.URL, "https://") && !loopbackHTTP(c.URL) {
			return errors.New("sink webhook: url must be https")
		}
		if c.SecretEnv == "" {
			return errors.New("sink webhook: secret_env is required, so the receiver can tell the event is from the harness")
		}
	case "sqs":
		if !strings.HasPrefix(c.QueueURL, "https://") || c.Region == "" {
			return errors.New("sink sqs: queue_url (https) and region are required")
		}
	default:
		return fmt.Errorf("sink: unknown kind %q", c.Kind)
	}
	return nil
}

// loopbackHTTP allows plain HTTP to this machine only, for local testing.
func loopbackHTTP(u string) bool {
	return strings.HasPrefix(u, "http://127.0.0.1:") || strings.HasPrefix(u, "http://localhost:") || strings.HasPrefix(u, "http://[::1]:")
}

// Name is how a sink is referred to in a run record.
func (c Config) Name() string {
	switch c.Kind {
	case "s3":
		return "s3://" + c.Bucket + "/" + strings.Trim(c.Prefix, "/")
	case "webhook":
		// The host only: a path or query may carry a token.
		if u, err := url.Parse(c.URL); err == nil {
			return "webhook " + u.Host
		}
		return "webhook"
	case "sqs":
		return "sqs " + c.QueueURL[strings.LastIndex(c.QueueURL, "/")+1:]
	}
	return c.Kind
}

// Run is what is being delivered.
type Run struct {
	RunID    string
	App      string
	Env      string
	Finished time.Time
	// Files are the run's own files to store, by the name to store them
	// under, such as "run.json" and "findings.jsonl". Missing files are
	// skipped.
	Files map[string]string
	// Evidence maps a plugin name to its evidence directory.
	Evidence map[string]string
	// Event builds the event to send, given where the files were stored.
	Event func(stored []string) ([]byte, error)
}

// Delivery is the outcome for one sink.
type Delivery struct {
	Sink     string `json:"sink"`
	OK       bool   `json:"ok"`
	Optional bool   `json:"optional,omitempty"`
	Location string `json:"location,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Options are the outside world, replaceable in tests.
type Options struct {
	AWS       string                      // AWS CLI binary; empty means "aws"
	LookupEnv func(string) (string, bool) // nil means os.LookupEnv
	HTTP      *http.Client                // nil means a client with a 15 second timeout
	Backoff   time.Duration               // between webhook attempts; zero means 2 seconds
}

// Deliver sends a run to every sink. Storage sinks go first, so events can
// say where the files are. It never stops at a failure: each sink gets its
// turn, and each outcome is returned.
func Deliver(ctx context.Context, sinks []Config, run Run, opts Options) []Delivery {
	if opts.LookupEnv == nil {
		opts.LookupEnv = os.LookupEnv
	}
	if opts.HTTP == nil {
		opts.HTTP = &http.Client{Timeout: 15 * time.Second}
	}
	// A redirect is not a delivery. Following one can drop the body and
	// the signature, and the final 2xx would then count as received.
	noRedirect := *opts.HTTP
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	opts.HTTP = &noRedirect
	if opts.AWS == "" {
		opts.AWS = "aws"
	}
	if opts.Backoff == 0 {
		opts.Backoff = 2 * time.Second
	}
	out := make([]Delivery, len(sinks))
	var stored []string
	for i, c := range sinks {
		if c.Kind != "s3" {
			continue
		}
		loc, err := storeS3(ctx, c, run, opts)
		out[i] = result(c, loc, err)
		if err == nil {
			stored = append(stored, loc)
		}
	}
	for i, c := range sinks {
		if c.Kind == "s3" {
			continue
		}
		event, err := run.Event(stored)
		if err == nil {
			switch c.Kind {
			case "webhook":
				err = postWebhook(ctx, c, event, opts)
			case "sqs":
				err = sendSQS(ctx, c, event, opts)
			default:
				err = fmt.Errorf("unknown sink kind %q", c.Kind)
			}
		}
		out[i] = result(c, "", err)
	}
	return out
}

func result(c Config, location string, err error) Delivery {
	d := Delivery{Sink: c.Name(), OK: err == nil, Optional: c.Optional, Location: location}
	if err != nil {
		d.Error = err.Error()
	}
	return d
}

// Failed reports whether any sink that is not optional failed.
func Failed(deliveries []Delivery) (string, bool) {
	for _, d := range deliveries {
		if !d.OK && !d.Optional {
			return d.Sink + ": " + d.Error, true
		}
	}
	return "", false
}

func aws(ctx context.Context, opts Options, region string, args ...string) error {
	cmd := exec.CommandContext(ctx, opts.AWS, append(args, "--region", region)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("aws %s %s: %w: %s", args[0], args[1], err, msg)
	}
	return nil
}

// storeS3 uploads the run's files under a key laid out for querying by
// app, environment and date.
func storeS3(ctx context.Context, c Config, run Run, opts Options) (string, error) {
	for _, part := range []string{run.App, run.Env, run.RunID} {
		if part == "" || strings.ContainsAny(part, "/\\ ") {
			return "", fmt.Errorf("%q cannot be used in an object key", part)
		}
	}
	key := "app=" + run.App + "/env=" + run.Env + "/date=" + run.Finished.UTC().Format("2006-01-02") + "/run=" + run.RunID
	if p := strings.Trim(c.Prefix, "/"); p != "" {
		key = p + "/" + key
	}
	base := "s3://" + c.Bucket + "/" + key
	uploaded := 0
	for name, file := range run.Files {
		if _, err := os.Stat(file); err != nil {
			continue
		}
		if err := aws(ctx, opts, c.Region, "s3", "cp", file, base+"/"+name, "--only-show-errors"); err != nil {
			return "", err
		}
		uploaded++
	}
	if uploaded == 0 {
		return "", errors.New("the run has no files to store")
	}
	if c.IncludeEvidence {
		for plugin, dir := range run.Evidence {
			if entries, err := os.ReadDir(dir); err != nil || len(entries) == 0 {
				continue
			}
			if err := aws(ctx, opts, c.Region, "s3", "cp", dir, base+"/evidence/"+filepath.Base(plugin), "--recursive", "--only-show-errors"); err != nil {
				return "", err
			}
		}
	}
	return base, nil
}

// SignatureHeader and TimestampHeader carry the webhook's authenticity. The
// signature is HMAC-SHA256 over "TIMESTAMP.BODY" with the shared secret,
// hex-encoded after "sha256=". A receiver should reject a timestamp more
// than a few minutes old, which stops a captured event being replayed.
const (
	SignatureHeader = "X-Seamline-Signature"
	TimestampHeader = "X-Seamline-Timestamp"
)

// Sign returns the signature header value for a body sent at a time.
func Sign(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10) + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func postWebhook(ctx context.Context, c Config, event []byte, opts Options) error {
	secret, ok := opts.LookupEnv(c.SecretEnv)
	if !ok || len(secret) < 16 {
		return fmt.Errorf("environment variable %s must hold a signing secret of at least 16 characters", c.SecretEnv)
	}
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(opts.Backoff):
			}
		}
		now := time.Now().Unix()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(event))
		if err != nil {
			return errors.New("webhook URL is malformed")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(TimestampHeader, strconv.FormatInt(now, 10))
		req.Header.Set(SignatureHeader, Sign(secret, now, event))
		resp, err := opts.HTTP.Do(req)
		if err != nil {
			last = errors.New("the webhook could not be reached") // the error text would repeat the URL
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			return nil
		case resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests:
			// The receiver refused it; sending it again will not help.
			return fmt.Errorf("the webhook answered status %d", resp.StatusCode)
		}
		last = fmt.Errorf("the webhook answered status %d", resp.StatusCode)
	}
	return last
}

func sendSQS(ctx context.Context, c Config, event []byte, opts Options) error {
	// The body goes in a private file, not on the command line.
	dir, err := os.MkdirTemp("", "seamline-sqs-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "event.json")
	if err := os.WriteFile(file, event, 0o600); err != nil {
		return err
	}
	return aws(ctx, opts, c.Region, "sqs", "send-message", "--queue-url", c.QueueURL, "--message-body", "file://"+file, "--output", "json")
}
