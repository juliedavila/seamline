package callerauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/oidc"
	"github.com/juliedavila/seamline/internal/sigv4"
)

// OIDCCaller admits a workload token from one issuer.
type OIDCCaller struct {
	Issuer string `json:"issuer"`
	// Audience must be in the token's aud: a token minted for another
	// service is refused.
	Audience string `json:"audience"`
	// Match lists, per claim, the values that identify the scope proxy,
	// for example {"sub": ["system:serviceaccount:seamline:proxy"]}. Every
	// listed claim must match. At least one is required: without it any
	// workload the issuer knows could ask for sessions.
	Match map[string][]string `json:"match"`
}

// AWSCaller admits a caller that proves it runs as one of the listed roles.
type AWSCaller struct {
	Region string `json:"region"`
	// Audience names this broker. The proxy signs it into its request.
	Audience string `json:"audience"`
	// Roles are IAM role ARNs, such as arn:aws:iam::123456789012:role/seamline-proxy.
	Roles []string `json:"roles"`
}

// TLSCaller admits a caller whose client certificate carries one of the
// listed names: a DNS name, a URI such as a SPIFFE ID, or the common name.
type TLSCaller struct {
	Names []string `json:"names"`
}

// ServerTLS makes the broker serve HTTPS.
type ServerTLS struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	// ClientCAFile is a PEM file of the authorities that may sign a
	// caller's certificate. Required with caller_tls.
	ClientCAFile string `json:"client_ca_file,omitempty"`
}

// Rules are the ways the broker admits a caller. A caller is admitted by
// any one of the ways that are set; at least one must be.
type Rules struct {
	TokenEnv string
	OIDC     []OIDCCaller
	AWS      *AWSCaller
	TLS      *TLSCaller
	Server   *ServerTLS
}

// Validate reports the first problem with the rules.
func (r Rules) Validate() error {
	if r.TokenEnv == "" && len(r.OIDC) == 0 && r.AWS == nil && r.TLS == nil {
		return errors.New("config: set at least one of caller_token_env, caller_oidc, caller_aws and caller_tls")
	}
	for i, o := range r.OIDC {
		if err := o.validate(i); err != nil {
			return err
		}
	}
	if a := r.AWS; a != nil {
		if err := a.validate(); err != nil {
			return err
		}
	}
	return r.validateTLS()
}

// validateTLS reports the first problem with the tls and caller_tls rules.
func (r Rules) validateTLS() error {
	if s := r.Server; s != nil && (s.CertFile == "" || s.KeyFile == "") {
		return errors.New("config: tls needs cert_file and key_file")
	}
	if r.TLS != nil {
		if len(r.TLS.Names) == 0 {
			return errors.New("config: caller_tls needs at least one name")
		}
		if r.Server == nil || r.Server.ClientCAFile == "" {
			return errors.New("config: caller_tls needs tls with client_ca_file, so client certificates can be checked")
		}
	}
	return nil
}

// validate reports the first problem with the caller_oidc entry at index i.
func (o OIDCCaller) validate(i int) error {
	if o.Issuer == "" || o.Audience == "" {
		return fmt.Errorf("config: caller_oidc[%d] needs issuer and audience", i)
	}
	if len(o.Match) == 0 {
		return fmt.Errorf("config: caller_oidc[%d] needs match: without it any workload of that issuer is admitted", i)
	}
	for claim, values := range o.Match {
		if claim == "" || len(values) == 0 {
			return fmt.Errorf("config: caller_oidc[%d] match needs a claim name and at least one value", i)
		}
	}
	return nil
}

// validate reports the first problem with the caller_aws rule.
func (a *AWSCaller) validate() error {
	if a.Region == "" || a.Audience == "" || len(a.Roles) == 0 {
		return errors.New("config: caller_aws needs region, audience and at least one role")
	}
	for _, role := range a.Roles {
		if _, ok := roleOf(role); !ok {
			return fmt.Errorf("config: caller_aws role %q is not an IAM role ARN", role)
		}
	}
	return nil
}

// Verifier checks a caller against the rules.
type Verifier struct {
	rules   Rules
	token   *[32]byte
	oidc    []*oidc.Verifier
	http    *http.Client
	stsHost string // "https://sts.REGION.amazonaws.com", or a stand-in for tests
	roles   map[string]bool
	names   map[string]bool
}

// ServerOptions are for tests.
type ServerOptions struct {
	LookupEnv func(string) (string, bool)
	// HTTP fetches issuers' keys and calls AWS. Nil means a default client.
	HTTP *http.Client
	// STSEndpoint replaces https://sts.REGION.amazonaws.com.
	STSEndpoint string
}

// NewVerifier checks the rules and reads the shared token, if there is one.
func NewVerifier(r Rules, opts ServerOptions) (*Verifier, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	v := &Verifier{rules: r, http: opts.HTTP, roles: map[string]bool{}, names: map[string]bool{}}
	if v.http == nil {
		v.http = &http.Client{Timeout: 10 * time.Second}
	}
	if r.TokenEnv != "" {
		token, ok := lookup(r.TokenEnv)
		token = strings.TrimSpace(token) // a header value never carries surrounding space
		if !ok || len(token) < 16 {
			return nil, fmt.Errorf("environment variable %s must hold a caller token of at least 16 characters", r.TokenEnv)
		}
		sum := sha256.Sum256([]byte(token))
		v.token = &sum
	}
	for _, o := range r.OIDC {
		v.oidc = append(v.oidc, &oidc.Verifier{Issuer: o.Issuer, Audience: o.Audience, HTTP: opts.HTTP})
	}
	if r.AWS != nil {
		v.stsHost = "https://" + sigv4.STSHost(r.AWS.Region)
		if opts.STSEndpoint != "" {
			v.stsHost = strings.TrimRight(opts.STSEndpoint, "/")
		}
		for _, role := range r.AWS.Roles {
			arn, _ := roleOf(role)
			v.roles[arn] = true
		}
	}
	if r.TLS != nil {
		for _, n := range r.TLS.Names {
			v.names[n] = true
		}
	}
	return v, nil
}

// Verify says who the caller is, as a short text for the log such as
// "aws:arn:aws:iam::123456789012:role/seamline-proxy", or why it was refused.
// The reason is for the broker's log and is never sent to the caller.
func (v *Verifier) Verify(r *http.Request) (string, error) {
	var reasons []string
	auth := r.Header.Get("Authorization")
	if signed, ok := strings.CutPrefix(auth, AWSScheme+" "); ok {
		if v.rules.AWS == nil {
			reasons = append(reasons, "an AWS identity was presented and caller_aws is not set")
		} else if who, err := v.aws(r.Context(), signed); err == nil {
			return who, nil
		} else {
			reasons = append(reasons, "aws: "+err.Error())
		}
	}
	if token, ok := strings.CutPrefix(auth, "Bearer "); ok && token != "" {
		if v.token != nil {
			sum := sha256.Sum256([]byte(token))
			if subtle.ConstantTimeCompare(sum[:], v.token[:]) == 1 {
				return "token", nil
			}
			reasons = append(reasons, "the shared token does not match")
		}
		for i, verifier := range v.oidc {
			who, err := matchClaims(verifier, v.rules.OIDC[i], token)
			if err == nil {
				return who, nil
			}
			reasons = append(reasons, "oidc: "+err.Error())
		}
	}
	if v.rules.TLS != nil {
		if who, err := v.certificate(r.TLS); err == nil {
			return who, nil
		} else {
			reasons = append(reasons, "tls: "+err.Error())
		}
	}
	if len(reasons) == 0 {
		return "", errors.New("the caller presented no identity")
	}
	return "", errors.New(strings.Join(reasons, "; "))
}

func matchClaims(v *oidc.Verifier, rule OIDCCaller, token string) (string, error) {
	claims, err := v.VerifyClaims(token)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(rule.Match))
	for claim := range rule.Match {
		names = append(names, claim)
	}
	sort.Strings(names)
	for _, claim := range names {
		got, _ := claims[claim].(string)
		matched := false
		for _, want := range rule.Match[claim] {
			if got != "" && got == want {
				matched = true
			}
		}
		if !matched {
			return "", fmt.Errorf("claim %s does not match", claim)
		}
	}
	sub, _ := claims["sub"].(string)
	return "oidc:" + sub, nil
}

var assumedRole = regexp.MustCompile(`^arn:(aws[a-z-]*):sts::(\d{12}):assumed-role/([^/]+)/[^/]+$`)
var iamRole = regexp.MustCompile(`^arn:(aws[a-z-]*):iam::(\d{12}):role/(?:[^/]+/)*([^/]+)$`)

// roleOf reduces what AWS says about a caller, or a role as configured, to
// one form: the role's ARN without its path. AWS reports a running role as
// an assumed-role ARN, which carries the role's name and never its path.
func roleOf(arn string) (string, bool) {
	if m := assumedRole.FindStringSubmatch(arn); m != nil {
		return "arn:" + m[1] + ":iam::" + m[2] + ":role/" + m[3], true
	}
	if m := iamRole.FindStringSubmatch(arn); m != nil {
		return "arn:" + m[1] + ":iam::" + m[2] + ":role/" + m[3], true
	}
	return "", false
}

// aws sends the caller's signed who-am-I request to AWS and checks the
// answer names an allowed role. The request is sent only to the Region's
// own STS address, with this broker's audience: AWS refuses it unless the
// caller signed that same audience.
func (v *Verifier) aws(ctx context.Context, encoded string) (string, error) {
	u, err := v.signedRequest(encoded)
	if err != nil {
		return "", err
	}
	arn, err := v.callerARN(ctx, u)
	if err != nil {
		return "", err
	}
	role, ok := roleOf(arn)
	if !ok || !v.roles[role] {
		return "", fmt.Errorf("%s is not an allowed role", arn)
	}
	return "aws:" + role, nil
}

// signedRequest decodes the caller's signed request and checks it is a
// caller-identity request for the Region's STS address that signs an audience.
func (v *Verifier) signedRequest(encoded string) (*url.URL, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("the signed request is not base64")
	}
	u, err := url.Parse(string(raw))
	if err != nil {
		return nil, errors.New("the signed request is not a URL")
	}
	q := u.Query()
	switch {
	case u.Scheme != "https" || u.Host != sigv4.STSHost(v.rules.AWS.Region) || u.Path != "/" || u.User != nil || u.Fragment != "":
		return nil, fmt.Errorf("the signed request is not for %s", sigv4.STSHost(v.rules.AWS.Region))
	case q.Get("Action") != "GetCallerIdentity":
		return nil, errors.New("the signed request is not a caller-identity request")
	case !signs(q.Get("X-Amz-SignedHeaders"), strings.ToLower(sigv4.AudienceHeader)):
		return nil, errors.New("the signed request does not sign an audience")
	}
	return u, nil
}

// callerARN sends the signed request to AWS with this broker's audience
// and returns the ARN AWS names as the caller.
func (v *Verifier) callerARN(ctx context.Context, u *url.URL) (string, error) {
	// The signed request is a credential until it expires. Errors from
	// here on end up in the log, so none may carry its address.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.stsHost+"/?"+u.RawQuery, nil)
	if err != nil {
		return "", errors.New("the signed request could not be sent")
	}
	req.Header.Set(sigv4.AudienceHeader, v.rules.AWS.Audience)
	resp, err := v.http.Do(req)
	if err != nil {
		var sent *url.Error
		if errors.As(err, &sent) {
			err = sent.Err // without the address
		}
		return "", fmt.Errorf("AWS could not be asked: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("AWS refused the signed request (status %d): wrong audience, expired or not signed by valid credentials", resp.StatusCode)
	}
	var out struct {
		Arn string `xml:"GetCallerIdentityResult>Arn"`
	}
	if err := xml.Unmarshal(body, &out); err != nil || out.Arn == "" {
		return "", errors.New("AWS's answer names no caller")
	}
	return out.Arn, nil
}

func signs(signedHeaders, name string) bool {
	for _, h := range strings.Split(signedHeaders, ";") {
		if h == name {
			return true
		}
	}
	return false
}

func (v *Verifier) certificate(state *tls.ConnectionState) (string, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return "", errors.New("no verified client certificate")
	}
	leaf := state.VerifiedChains[0][0]
	candidates := append([]string{}, leaf.DNSNames...)
	for _, u := range leaf.URIs {
		candidates = append(candidates, u.String())
	}
	if leaf.Subject.CommonName != "" {
		candidates = append(candidates, leaf.Subject.CommonName)
	}
	for _, name := range candidates {
		if v.names[name] {
			return "tls:" + name, nil
		}
	}
	return "", errors.New("the client certificate carries no allowed name")
}

// TLSConfig is the broker's TLS setup, or nil when it serves plain HTTP.
// A client certificate is demanded when it is the only way in, and
// otherwise checked when one is offered.
func (r Rules) TLSConfig() (*tls.Config, error) {
	s := r.Server
	if s == nil {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if s.ClientCAFile != "" {
		pem, err := os.ReadFile(s.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("tls: client_ca_file: %w", err)
		}
		cfg.ClientCAs = x509.NewCertPool()
		if !cfg.ClientCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls: client_ca_file %s holds no certificate", s.ClientCAFile)
		}
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
		if r.TLS != nil && r.TokenEnv == "" && len(r.OIDC) == 0 && r.AWS == nil {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	return cfg, nil
}
