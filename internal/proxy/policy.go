// Package proxy implements the Seamline scope proxy: the only network path
// from a plugin sandbox to an app under test.
package proxy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"strings"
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
)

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
	// MaxRequests caps requests for the job. Zero means no cap.
	MaxRequests int64 `json:"max_requests,omitempty"`
	// AllowTunnel permits CONNECT tunnels. Tunnelled traffic is encrypted,
	// so methods and paths inside it are not inspected. Off by default.
	AllowTunnel bool `json:"allow_tunnel,omitempty"`
	// AllowLoopback permits loopback targets. For local testing only.
	AllowLoopback bool `json:"allow_loopback,omitempty"`
}

// Config is the proxy's configuration file.
type Config struct {
	Listen string   `json:"listen"`
	Jobs   []Policy `json:"jobs"`
}

// LoadConfig reads and validates a configuration file.
func LoadConfig(file string) (Config, error) {
	var c Config
	b, err := os.ReadFile(file)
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
	if len(c.Jobs) == 0 {
		return errors.New("config: at least one job is required")
	}
	ids := map[string]bool{}
	tokens := map[string]bool{}
	for i, j := range c.Jobs {
		if j.JobID == "" {
			return fmt.Errorf("config: jobs[%d]: job_id is required", i)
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
		if j.MaxRequests < 0 {
			return fmt.Errorf("config: job %q: max_requests cannot be negative", j.JobID)
		}
	}
	return nil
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

// pathDenied reports whether urlPath falls under any denied prefix. The path
// is cleaned first, so "/a/../logout" matches a "/logout" rule. Matching is
// case-insensitive and on segment boundaries: "/logout" matches "/logout"
// and "/logout/now" but not "/logout2".
func pathDenied(denied []string, urlPath string) bool {
	clean := strings.ToLower(path.Clean("/" + urlPath))
	for _, d := range denied {
		d = strings.ToLower(path.Clean(d))
		if d == "/" || clean == d || strings.HasPrefix(clean, d+"/") {
			return true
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
