package proxy

import (
	"crypto/x509"
	"fmt"

	"github.com/juliedavila/seamline/internal/configsrc"
)

// UpstreamRoots returns the system's certificate authorities plus those in
// the PEM that ref names: a file path, or "env:NAME" for an environment
// variable. A reference that yields no certificate is an error, so a typo
// cannot quietly leave targets unverifiable.
func UpstreamRoots(ref string) (*x509.CertPool, error) {
	pem, err := configsrc.Read(ref)
	if err != nil {
		return nil, fmt.Errorf("upstream_ca_file: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("upstream_ca_file: no certificates found in %s", ref)
	}
	return pool, nil
}
