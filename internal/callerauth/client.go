// Package callerauth is how the scope proxy proves to the identity broker
// which workload it is, and how the broker checks it. There are four ways,
// and a deployment picks what its platform offers:
//
//   - a shared token, held by both sides
//   - an OIDC workload token the platform writes to a file (Kubernetes
//     projected tokens, SPIFFE JWT-SVIDs, any OIDC issuer)
//   - an AWS role: the proxy signs a who-am-I request to AWS with its
//     role's credentials, and the broker sends it to AWS and reads the answer
//   - a client certificate (mutual TLS)
//
// Only the first needs a secret the two sides share.
package callerauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/sigv4"
)

// AWSScheme is the Authorization scheme that carries a signed AWS
// who-am-I request.
const AWSScheme = "Seamline-AWS"

// AWSClient makes the proxy prove its AWS role.
type AWSClient struct {
	// Region is the AWS Region whose STS endpoint is asked.
	Region string `json:"region"`
	// Audience names the broker. It must equal the broker's own
	// caller_aws.audience, so a request signed for one broker is refused by
	// any other.
	Audience string `json:"audience"`
}

// ClientTLS is the proxy's TLS setup for calls to the broker.
type ClientTLS struct {
	// CAFile is a PEM file of the authorities that may sign the broker's
	// certificate. Empty means the system's.
	CAFile string `json:"ca_file,omitempty"`
	// CertFile and KeyFile are the proxy's own certificate, for mutual
	// TLS. They are read again at every connection, so a rotated
	// certificate is picked up without a restart.
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
}

// Client is what the proxy presents to the broker. Set one of TokenEnv,
// TokenFile and AWS, or a client certificate under TLS, or a certificate
// together with one of the three.
type Client struct {
	// TokenEnv names the environment variable holding a shared token.
	TokenEnv string `json:"token_env,omitempty"`
	// TokenFile is a file holding an OIDC workload token. It is read at
	// every call, because platforms replace it as it nears expiry.
	TokenFile string     `json:"token_file,omitempty"`
	AWS       *AWSClient `json:"aws,omitempty"`
	TLS       *ClientTLS `json:"tls,omitempty"`
}

// Validate reports the first problem with the settings.
func (c Client) Validate() error {
	ways := 0
	for _, set := range []bool{c.TokenEnv != "", c.TokenFile != "", c.AWS != nil} {
		if set {
			ways++
		}
	}
	cert := c.TLS != nil && c.TLS.CertFile != ""
	switch {
	case ways > 1:
		return errors.New("broker: set only one of token_env, token_file and aws")
	case ways == 0 && !cert:
		return errors.New("broker: set one of token_env, token_file, aws, or a client certificate under tls")
	case c.AWS != nil && (c.AWS.Region == "" || c.AWS.Audience == ""):
		return errors.New("broker: aws needs region and audience")
	case c.TLS != nil && (c.TLS.CertFile == "") != (c.TLS.KeyFile == ""):
		return errors.New("broker: tls needs cert_file and key_file together")
	}
	return nil
}

// Credential presents the proxy's identity on each call to the broker.
type Credential struct {
	cfg   Client
	token string // the shared token
	aws   *sigv4.Provider
	now   func() time.Time
}

// ClientOptions are for tests.
type ClientOptions struct {
	LookupEnv func(string) (string, bool)
	AWS       *sigv4.Provider
	Now       func() time.Time
}

// NewCredential checks the settings and reads what can be read up front.
func NewCredential(c Client, opts ClientOptions) (*Credential, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	cr := &Credential{cfg: c, aws: opts.AWS, now: opts.Now}
	if cr.now == nil {
		cr.now = time.Now
	}
	if cr.aws == nil {
		cr.aws = &sigv4.Provider{LookupEnv: lookup}
	}
	if c.TokenEnv != "" {
		token, ok := lookup(c.TokenEnv)
		// A secret stored from a file often ends in a newline, which is
		// not a valid header value and would fail every sign-in.
		cr.token = strings.TrimSpace(token)
		if !ok || cr.token == "" {
			return nil, fmt.Errorf("broker: environment variable %s is not set", c.TokenEnv)
		}
	}
	if c.TokenFile != "" {
		if _, err := cr.fileToken(); err != nil {
			return nil, err
		}
	}
	if c.TLS != nil {
		if _, err := cr.TLSConfig(); err != nil {
			return nil, err
		}
		if c.TLS.CertFile != "" {
			if _, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile); err != nil {
				return nil, fmt.Errorf("broker: client certificate: %w", err)
			}
		}
	}
	return cr, nil
}

func (c *Credential) fileToken() (string, error) {
	b, err := os.ReadFile(c.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("broker: workload token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("broker: workload token file %s is empty", c.cfg.TokenFile)
	}
	return token, nil
}

// Apply adds the proxy's identity to a request to the broker. With only a
// client certificate there is nothing to add: the connection carries it.
func (c *Credential) Apply(ctx context.Context, req *http.Request) error {
	switch {
	case c.token != "":
		req.Header.Set("Authorization", "Bearer "+c.token)
	case c.cfg.TokenFile != "":
		token, err := c.fileToken()
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	case c.cfg.AWS != nil:
		creds, err := c.aws.Get(ctx)
		if err != nil {
			return fmt.Errorf("broker: %w", err)
		}
		signed, err := sigv4.PresignCallerIdentity(creds, c.cfg.AWS.Region, c.cfg.AWS.Audience, c.now(), time.Minute)
		if err != nil {
			return fmt.Errorf("broker: %w", err)
		}
		req.Header.Set("Authorization", AWSScheme+" "+base64.RawURLEncoding.EncodeToString([]byte(signed)))
	}
	return nil
}

// TLSConfig is the TLS setup for the connection to the broker, or nil when
// none was configured.
func (c *Credential) TLSConfig() (*tls.Config, error) {
	t := c.cfg.TLS
	if t == nil {
		return nil, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if t.CAFile != "" {
		pem, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("broker: ca_file: %w", err)
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("broker: ca_file %s holds no certificate", t.CAFile)
		}
	}
	if t.CertFile != "" {
		cert, key := t.CertFile, t.KeyFile
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			pair, err := tls.LoadX509KeyPair(cert, key)
			if err != nil {
				return nil, err
			}
			return &pair, nil
		}
	}
	return cfg, nil
}
