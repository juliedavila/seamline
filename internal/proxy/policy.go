// Package proxy implements the Seamline scope proxy: the only network path
// from a plugin sandbox to an app under test.
package proxy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/juliedavila/seamline/internal/callerauth"
	"github.com/juliedavila/seamline/internal/configsrc"
	"github.com/juliedavila/seamline/internal/envname"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"time"
)

// ReservedHeaderPrefix marks headers that belong to the harness. The proxy
// consumes them and never forwards them to a target.
const ReservedHeaderPrefix = "X-Seamline-"

// Reasons a request is blocked. They appear in logs and in the
// X-Seamline-Block-Reason response header.
const (
	ReasonHostNotInScope   = "host_not_in_scope"
	ReasonMethodNotAllowed = "method_not_allowed"
	ReasonPathDenied       = "path_denied"
	ReasonBudgetExhausted  = "budget_exhausted"
	ReasonTunnelNotAllowed = "tunnel_not_allowed"
	ReasonAddressBlocked   = "address_blocked"
	ReasonPersonaUnknown   = "persona_unknown"
	ReasonPersonaWrongHost = "persona_not_valid_for_host"
	// The identity broker could not or would not supply a session.
	ReasonSessionUnavailable = "session_unavailable"
	// A session came from an issuer outside the non-production allowlist.
	ReasonSessionIssuer = "session_issuer_not_allowed"
	// A request to a service outside its listed methods or paths.
	ReasonServicePath = "service_path_not_allowed"
	// A request body to a service over the size limit.
	ReasonServiceBody = "service_body_too_large"
	// ReasonServiceNeedsTLS refuses a service call made without TLS.
	ReasonServiceNeedsTLS = "service_needs_tls"
)

// PersonaHeader selects which persona's session the proxy attaches.
const PersonaHeader = "X-Seamline-Persona"

// Persona says how the proxy attaches one persona's session to a request.
// The session comes either from the identity broker at run time (Broker) or
// from the proxy's environment at startup (ValueEnv). Either way it never
// appears in configuration and never reaches a plugin.
type Persona struct {
	// Header is the request header that carries the session, usually
	// Authorization or Cookie.
	Header string `json:"header"`
	// Prefix is put before the session value, for example "Bearer ".
	Prefix string `json:"prefix,omitempty"`
	// ValueEnv names the environment variable that holds the session value.
	// Set this or Broker, not both.
	ValueEnv string `json:"value_env,omitempty"`
	// Broker makes the proxy fetch this persona's session from the identity
	// broker, and renew it before it expires.
	Broker bool `json:"broker,omitempty"`
	// Hosts limits the session to these host:port entries. Empty means every
	// host in the job's scope.
	Hosts []string `json:"hosts,omitempty"`
}

// Policy is the scope of one job. It is set by the harness, never by the
// plugin and never by the repository being scanned.
type Policy struct {
	// JobID is the proxy username the plugin presents.
	JobID string `json:"job_id"`
	// TokenSHA256 is the lowercase hex SHA-256 of the job's proxy token.
	// The token itself is never stored in configuration.
	TokenSHA256 string `json:"token_sha256"`
	// AllowedHosts lists every host:port the job may reach.
	AllowedHosts []string `json:"allowed_hosts"`
	// Methods lists allowed HTTP methods. Empty means GET, HEAD, OPTIONS.
	Methods []string `json:"methods,omitempty"`
	// DenyPaths lists path prefixes that are always blocked.
	DenyPaths []string `json:"deny_paths,omitempty"`
	// MaxRequests caps requests for the job. Required: a scan is bounded.
	MaxRequests int64 `json:"max_requests"`
	// AllowTunnel permits CONNECT tunnels. Tunnelled traffic is encrypted,
	// so methods and paths inside it are not inspected. Off by default.
	AllowTunnel bool `json:"allow_tunnel,omitempty"`
	// InterceptTLS makes the proxy terminate TLS for CONNECT requests so the
	// same method, path and persona rules apply to HTTPS. Plugins must trust
	// the proxy's CA. It takes precedence over AllowTunnel.
	InterceptTLS bool `json:"intercept_tls,omitempty"`
	// Personas maps a persona handle to the session the proxy attaches.
	Personas map[string]Persona `json:"personas,omitempty"`
	// DefaultPersona is used when a request names no persona. Empty means
	// such requests go out unauthenticated.
	DefaultPersona string `json:"default_persona,omitempty"`
	// PassHeaders lists credential headers the plugin may send to the
	// target itself. By default the proxy drops Authorization, Cookie,
	// X-Api-Key and Api-Key from every plugin request: a plugin holds no
	// credentials, so one it sends is one it should not have. A header a
	// persona's session uses is always dropped, listed here or not.
	PassHeaders []string `json:"pass_headers,omitempty"`
	// AllowLoopback permits loopback targets. For local testing only.
	AllowLoopback bool `json:"allow_loopback,omitempty"`
	// Services lists the configured services this job may call, and
	// ServiceRequests is its budget for those calls.
	Services        []string `json:"services,omitempty"`
	ServiceRequests int64    `json:"service_requests,omitempty"`
	// App and Env name the application and environment under test. The
	// identity broker decides on them, so they are required when a persona
	// uses the broker.
	App string `json:"app,omitempty"`
	Env string `json:"env,omitempty"`
}

// Service is something other than a target that a job may be allowed to
// call through the proxy, with the proxy attaching the credential. The one
// use today is a model API for an agent plugin, so the plugin holds no API
// key. A service is a deliberate, narrow exception to "plugins reach only
// their target": one host, listed methods and listed path prefixes.
type Service struct {
	// Host is the service's host:port.
	Host string `json:"host"`
	// Header and Prefix say how the credential is attached; ValueEnv names
	// the environment variable that holds it.
	Header   string `json:"header"`
	Prefix   string `json:"prefix,omitempty"`
	ValueEnv string `json:"value_env"`
	// Methods defaults to POST. PathPrefixes is required.
	Methods      []string `json:"methods,omitempty"`
	PathPrefixes []string `json:"path_prefixes"`
	// AllowLoopback permits a loopback address. For local testing only.
	AllowLoopback bool `json:"allow_loopback,omitempty"`
	// PlainHTTP permits a call to the service without TLS. The credential
	// then crosses the network in the clear, so this is for a stand-in on a
	// local network only. Without it a plain HTTP call is refused.
	PlainHTTP bool `json:"plain_http,omitempty"`
	// NoRedaction turns off redaction of request bodies. By default the
	// proxy removes secrets and personal data from everything a job sends
	// to a service, whether or not the plugin already did, because the
	// service is where data leaves the harness.
	NoRedaction bool `json:"no_redaction,omitempty"`
}

// MaxServiceBody is the largest request body a job may send to a service.
const MaxServiceBody = 8 << 20

// BrokerConfig says where the identity broker is.
type BrokerConfig struct {
	URL string `json:"url"`
	// How the proxy proves to the broker which workload it is. Set one of
	// TokenEnv, TokenFile and AWS, or a client certificate under TLS.
	//
	// TokenEnv names the environment variable holding a shared token.
	TokenEnv string `json:"token_env,omitempty"`
	// TokenFile is a file holding an OIDC workload token, read at each call.
	TokenFile string `json:"token_file,omitempty"`
	// AWS makes the proxy prove the AWS role it runs as.
	AWS *callerauth.AWSClient `json:"aws,omitempty"`
	// TLS sets the authorities trusted for the broker's certificate and
	// the proxy's own client certificate.
	TLS *callerauth.ClientTLS `json:"tls,omitempty"`
}

func (b BrokerConfig) client() callerauth.Client {
	return callerauth.Client{TokenEnv: b.TokenEnv, TokenFile: b.TokenFile, AWS: b.AWS, TLS: b.TLS}
}

// Config is the proxy's configuration file.
type Config struct {
	Listen string `json:"listen"`
	// UpstreamCAFile is a PEM file of extra certificate authorities to trust
	// when connecting to targets, for environments with a private CA.
	// "env:NAME" reads the PEM from an environment variable instead, for
	// a container with no file system of its own to put it on.
	UpstreamCAFile string `json:"upstream_ca_file,omitempty"`
	// Broker is the identity broker that supplies sessions for personas
	// marked "broker".
	Broker *BrokerConfig `json:"broker,omitempty"`
	// AllowedIssuers is the non-production issuer allowlist. The proxy
	// attaches a brokered session only if its token names one of these
	// issuers. This repeats the broker's own check on purpose.
	AllowedIssuers []string `json:"allowed_issuers,omitempty"`
	// Services are non-target endpoints jobs may be allowed to call, keyed
	// by name. A job may use one only if its policy or ticket lists it.
	Services map[string]Service `json:"services,omitempty"`
	// Tickets lets the proxy accept jobs from signed tickets, so jobs need
	// not be listed here.
	Tickets *TicketConfig `json:"tickets,omitempty"`
	// Jobs are fixed jobs. Optional when tickets are configured.
	Jobs []Policy `json:"jobs,omitempty"`
}

// TicketConfig says which signed job tickets the proxy accepts. A ticket is
// signed by the orchestrator; this section is the proxy's own ceiling, and
// no ticket can exceed it.
type TicketConfig struct {
	// PublicKeyFiles are the orchestrator's ticket verification keys. More
	// than one allows key rotation.
	PublicKeyFiles []string `json:"public_key_files,omitempty"`
	// MaxTTLSeconds caps a ticket's lifetime. Default 3600.
	MaxTTLSeconds int `json:"max_ttl_seconds,omitempty"`
	// MaxRequests caps any ticket's request budget.
	MaxRequests int64 `json:"max_requests"`
	// MaxServiceRequests caps any ticket's budget for service calls.
	// Required when a scope allows a service.
	MaxServiceRequests int64 `json:"max_service_requests,omitempty"`
	// PersonaHeader and PersonaPrefix say how a brokered session is attached
	// for ticket jobs. Defaults: Authorization and "Bearer ".
	PersonaHeader string `json:"persona_header,omitempty"`
	PersonaPrefix string `json:"persona_prefix,omitempty"`
	// Scopes lists, per app and environment, the most a ticket may ask for.
	Scopes []TicketScope `json:"scopes"`
}

// TicketScope is the ceiling for one app in one environment.
type TicketScope struct {
	App string `json:"app"`
	Env string `json:"env"`
	// Hosts are the only host:port targets a ticket for this app and
	// environment may name.
	Hosts []string `json:"hosts"`
	// Methods are the only methods a ticket may allow. Empty means GET,
	// HEAD and OPTIONS.
	Methods []string `json:"methods,omitempty"`
	// DenyPaths are always denied, whatever the ticket says.
	DenyPaths     []string `json:"deny_paths,omitempty"`
	InterceptTLS  bool     `json:"intercept_tls,omitempty"`
	AllowLoopback bool     `json:"allow_loopback,omitempty"`
	// PassHeaders lists credential headers a plugin may send to this app
	// itself, for an app that needs, say, a cookie it set before sign-in.
	// Empty means the proxy drops them all.
	PassHeaders []string `json:"pass_headers,omitempty"`
	// Services are the services a ticket for this app and environment may
	// ask for. Empty means none: an agent plugin cannot run against it.
	Services []string `json:"services,omitempty"`
}

// MaxTTL is the longest ticket lifetime the proxy accepts.
func (t *TicketConfig) MaxTTL() time.Duration {
	if t.MaxTTLSeconds <= 0 {
		return time.Hour
	}
	return time.Duration(t.MaxTTLSeconds) * time.Second
}

func (t *TicketConfig) validate() error {
	if t.MaxRequests <= 0 {
		return errors.New("config: tickets: max_requests is required")
	}
	if t.MaxTTLSeconds < 0 || t.MaxTTLSeconds > 24*3600 {
		return errors.New("config: tickets: max_ttl_seconds must be between 0 and 86400")
	}
	if len(t.Scopes) == 0 {
		return errors.New("config: tickets: at least one scope is required")
	}
	if t.PersonaHeader != "" {
		if h := http.CanonicalHeaderKey(t.PersonaHeader); forbiddenSessionHeader[h] ||
			strings.HasPrefix(strings.ToLower(h), strings.ToLower(ReservedHeaderPrefix)) {
			return fmt.Errorf("config: tickets: persona_header cannot be %q", t.PersonaHeader)
		}
	}
	seen := map[string]bool{}
	for _, sc := range t.Scopes {
		if err := sc.validate(seen); err != nil {
			return err
		}
	}
	return nil
}

// validate checks one ticket scope. seen holds the scopes checked before
// it, so a second scope for the same app and environment is refused.
func (sc TicketScope) validate(seen map[string]bool) error {
	if sc.App == "" || sc.Env == "" {
		return errors.New("config: tickets: every scope needs app and env")
	}
	if envname.Production(sc.Env) {
		return fmt.Errorf("config: tickets: scope %s/%s is a production environment", sc.App, sc.Env)
	}
	if seen[sc.App+"/"+sc.Env] {
		return fmt.Errorf("config: tickets: duplicate scope %s/%s", sc.App, sc.Env)
	}
	seen[sc.App+"/"+sc.Env] = true
	if len(sc.Hosts) == 0 {
		return fmt.Errorf("config: tickets: scope %s/%s needs hosts", sc.App, sc.Env)
	}
	for _, h := range sc.Hosts {
		if _, _, err := net.SplitHostPort(h); err != nil {
			return fmt.Errorf("config: tickets: scope %s/%s: host %q must be host:port", sc.App, sc.Env, h)
		}
	}
	for _, d := range sc.DenyPaths {
		if !strings.HasPrefix(d, "/") {
			return fmt.Errorf("config: tickets: scope %s/%s: deny path %q must start with /", sc.App, sc.Env, d)
		}
	}
	return nil
}

// LoadConfig reads and validates a configuration file.
func LoadConfig(file string) (Config, error) {
	var c Config
	b, err := configsrc.Read(file)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("parse %s: %w", file, err)
	}
	return c, c.Validate()
}

// Validate reports the first problem in the configuration.
func (c Config) Validate() error {
	if len(c.Jobs) == 0 && c.Tickets == nil {
		return errors.New("config: at least one job, or a tickets section, is required")
	}
	for name, svc := range c.Services {
		if err := svc.validate(name); err != nil {
			return err
		}
	}
	if err := c.validateServiceUse(); err != nil {
		return err
	}
	if c.Broker != nil {
		if err := c.Broker.validate(); err != nil {
			return err
		}
	}
	ids := map[string]bool{}
	tokens := map[string]bool{}
	for i, j := range c.Jobs {
		if err := validateJobIdentity(i, j, ids, tokens); err != nil {
			return err
		}
		if err := c.validateJob(j); err != nil {
			return err
		}
	}
	return nil
}

// validate checks that the broker has a URL and one usable way to prove
// which workload the proxy is.
func (b BrokerConfig) validate() error {
	if b.URL == "" {
		return errors.New("config: broker needs url")
	}
	if err := b.client().Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// validateJobIdentity checks a fixed job's ID, budget and token hash. ids
// and tokens hold those of the jobs checked before it, so a repeat is
// refused.
func validateJobIdentity(i int, j Policy, ids, tokens map[string]bool) error {
	if j.JobID == "" {
		return fmt.Errorf("config: jobs[%d]: job_id is required", i)
	}
	if j.MaxRequests <= 0 {
		return fmt.Errorf("config: jobs[%d]: max_requests is required; a job with no limit is not accepted", i)
	}
	if ids[j.JobID] {
		return fmt.Errorf("config: duplicate job_id %q", j.JobID)
	}
	ids[j.JobID] = true
	if b, err := hex.DecodeString(j.TokenSHA256); err != nil || len(b) != 32 || j.TokenSHA256 != strings.ToLower(j.TokenSHA256) {
		return fmt.Errorf("config: job %q: token_sha256 must be 64 lowercase hex characters", j.JobID)
	}
	if tokens[j.TokenSHA256] {
		return fmt.Errorf("config: job %q: token is shared with another job", j.JobID)
	}
	tokens[j.TokenSHA256] = true
	return nil
}

func (svc Service) validate(name string) error {
	if !personaName.MatchString(name) {
		return fmt.Errorf("config: service name %q is not a valid handle", name)
	}
	if _, _, err := net.SplitHostPort(svc.Host); err != nil {
		return fmt.Errorf("config: service %q: host must be host:port", name)
	}
	if svc.Header == "" || svc.ValueEnv == "" || !usableHeader(svc.Header) {
		return fmt.Errorf("config: service %q needs a usable header and a value_env", name)
	}
	if len(svc.PathPrefixes) == 0 {
		return fmt.Errorf("config: service %q needs path_prefixes: a service is never a whole host", name)
	}
	for _, pre := range svc.PathPrefixes {
		if !strings.HasPrefix(pre, "/") || pre == "/" {
			return fmt.Errorf("config: service %q: path prefix %q must start with / and not be the root", name, pre)
		}
	}
	return nil
}

// usableHeader reports whether a credential may be attached in this header:
// not one the proxy manages itself, and not one of its own.
func usableHeader(header string) bool {
	h := http.CanonicalHeaderKey(header)
	return h != "" && !forbiddenSessionHeader[h] && !strings.HasPrefix(strings.ToLower(h), strings.ToLower(ReservedHeaderPrefix))
}

// validateServiceUse checks that every service a ticket scope or a job
// names exists and has a budget.
func (c Config) validateServiceUse() error {
	if c.Tickets != nil {
		if err := c.validateTicketServices(); err != nil {
			return err
		}
	}
	for _, j := range c.Jobs {
		for _, name := range j.Services {
			if _, ok := c.Services[name]; !ok {
				return fmt.Errorf("config: job %q lists unknown service %q", j.JobID, name)
			}
		}
		if len(j.Services) > 0 && j.ServiceRequests <= 0 {
			return fmt.Errorf("config: job %q lists services, so it needs service_requests", j.JobID)
		}
	}
	return nil
}

// validateTicketServices checks the tickets section, and that every service
// a scope allows exists and has a budget.
func (c Config) validateTicketServices() error {
	if err := c.Tickets.validate(); err != nil {
		return err
	}
	for _, sc := range c.Tickets.Scopes {
		for _, name := range sc.Services {
			if _, ok := c.Services[name]; !ok {
				return fmt.Errorf("config: tickets: scope %s/%s allows unknown service %q", sc.App, sc.Env, name)
			}
			if c.Tickets.MaxServiceRequests <= 0 {
				return errors.New("config: tickets: max_service_requests is required when a scope allows a service")
			}
		}
	}
	return nil
}

// validateJob checks one fixed job's hosts, paths and personas.
func (c Config) validateJob(j Policy) error {
	if len(j.AllowedHosts) == 0 {
		return fmt.Errorf("config: job %q: allowed_hosts is required", j.JobID)
	}
	for _, h := range j.AllowedHosts {
		if _, _, err := net.SplitHostPort(h); err != nil {
			return fmt.Errorf("config: job %q: allowed host %q must be host:port", j.JobID, h)
		}
	}
	for _, p := range j.DenyPaths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("config: job %q: deny path %q must start with /", j.JobID, p)
		}
	}
	for name, p := range j.Personas {
		if err := c.validatePersona(j, name, p); err != nil {
			return err
		}
	}
	if j.DefaultPersona != "" {
		if _, ok := j.Personas[j.DefaultPersona]; !ok {
			return fmt.Errorf("config: job %q: default_persona %q is not defined", j.JobID, j.DefaultPersona)
		}
	}
	return nil
}

func (c Config) validatePersona(j Policy, name string, p Persona) error {
	if !personaName.MatchString(name) {
		return fmt.Errorf("config: job %q: persona %q must be a lowercase handle", j.JobID, name)
	}
	if err := c.validatePersonaSource(j, name, p); err != nil {
		return err
	}
	if !usableHeader(p.Header) {
		return fmt.Errorf("config: job %q: persona %q cannot use header %q", j.JobID, name, p.Header)
	}
	for _, h := range p.Hosts {
		if _, _, err := net.SplitHostPort(h); err != nil {
			return fmt.Errorf("config: job %q: persona %q host %q must be host:port", j.JobID, name, h)
		}
	}
	return nil
}

// validatePersonaSource checks that a persona's session comes from exactly
// one place, and that a brokered one has what the broker needs.
func (c Config) validatePersonaSource(j Policy, name string, p Persona) error {
	switch {
	case p.Broker && p.ValueEnv != "":
		return fmt.Errorf("config: job %q: persona %q sets both broker and value_env", j.JobID, name)
	case !p.Broker && p.ValueEnv == "":
		return fmt.Errorf("config: job %q: persona %q needs value_env or broker", j.JobID, name)
	case p.Broker && c.Broker == nil:
		return fmt.Errorf("config: job %q: persona %q uses the broker, but no broker is configured", j.JobID, name)
	case p.Broker && len(c.AllowedIssuers) == 0:
		return fmt.Errorf("config: job %q: persona %q uses the broker, so allowed_issuers is required", j.JobID, name)
	case p.Broker && (j.App == "" || j.Env == ""):
		return fmt.Errorf("config: job %q: persona %q uses the broker, so the job needs app and env", j.JobID, name)
	}
	return nil
}

var personaName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// forbiddenSessionHeader lists headers a persona may not set.
var forbiddenSessionHeader = map[string]bool{
	"Host": true, "Content-Length": true, "Connection": true, "Transfer-Encoding": true,
	"Proxy-Authorization": true, "Upgrade": true,
}

// normalizeHostPort lower-cases the host, drops a trailing dot and adds
// defaultPort when the port is missing. An empty defaultPort requires one.
func normalizeHostPort(hostport, defaultPort string) (string, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		if defaultPort == "" {
			return "", fmt.Errorf("missing port in %q", hostport)
		}
		host, port = hostport, defaultPort
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" {
		return "", fmt.Errorf("empty host in %q", hostport)
	}
	return net.JoinHostPort(host, port), nil
}

// pathDenied reports whether urlPath falls under any denied prefix.
// Matching is case-insensitive and on segment boundaries: "/logout" matches
// "/logout" and "/logout/now" but not "/logout2".
//
// The path is first reduced to what a lenient server would route on,
// because the app decides what a path means and the proxy cannot ask it:
//
//	/a/../logout          dot segments are resolved
//	/logout;jsessionid=1  a segment ends at ";" (matrix parameters, as Java servers read them)
//	/logout\x             a backslash is a separator to some servers
//	/logout.json          a format suffix on the last segment is ignored by some routers
//
// Each spelling is denied along with the plain one. This errs toward
// refusing: a deny rule exists to keep plugins away from a path.
func pathDenied(denied []string, urlPath string) bool {
	segments := strings.Split(strings.ReplaceAll(urlPath, "\\", "/"), "/")
	for i, seg := range segments {
		if cut := strings.IndexByte(seg, ';'); cut >= 0 {
			segments[i] = seg[:cut]
		}
	}
	clean := strings.ToLower(path.Clean("/" + strings.Join(segments, "/")))
	candidates := []string{clean}
	// The same path without a format suffix on its last segment.
	if dot := strings.LastIndexByte(clean, '.'); dot > strings.LastIndexByte(clean, '/')+1 {
		candidates = append(candidates, clean[:dot])
	}
	for _, d := range denied {
		d = strings.ToLower(path.Clean(d))
		for _, c := range candidates {
			if d == "/" || c == d || strings.HasPrefix(c, d+"/") {
				return true
			}
		}
	}
	return false
}

// awsIPv6Metadata is the IPv6 instance metadata address on AWS.
var awsIPv6Metadata = netip.MustParseAddr("fd00:ec2::254")

// ipAllowed reports whether the proxy may connect to ip. Link-local ranges
// (which include cloud metadata services), multicast and unspecified
// addresses are never reachable, whatever the allowlist says.
func ipAllowed(ip netip.Addr, allowLoopback bool) bool {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid(), ip.IsUnspecified(), ip.IsMulticast(),
		ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
		ip.IsInterfaceLocalMulticast(), ip == awsIPv6Metadata:
		return false
	case ip.IsLoopback():
		return allowLoopback
	}
	return true
}
