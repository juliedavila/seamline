// Package ticket implements signed job tickets. The orchestrator signs a
// short-lived ticket for each job; a plugin presents it to the scope proxy
// as its proxy password; the proxy verifies the signature and enforces what
// the ticket says.
//
// The proxy holds only public keys, so it keeps no job state to register or
// share and has no write interface, and a compromised proxy cannot mint a
// job. A ticket is not a secret from the plugin that carries it: it states
// the plugin's scope and contains no credentials.
package ticket

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/juliedavila/seamline/internal/configsrc"
	"strings"
	"time"
)

// Claims is what a ticket states about one job.
type Claims struct {
	JobID string `json:"job_id"`
	App   string `json:"app"`
	Env   string `json:"env"`
	// Hosts lists the host:port targets the job may reach.
	Hosts []string `json:"hosts"`
	// Methods lists allowed HTTP methods. Empty means GET, HEAD, OPTIONS.
	Methods   []string `json:"methods,omitempty"`
	DenyPaths []string `json:"deny_paths,omitempty"`
	// MaxRequests is the request budget. A ticket always carries one.
	MaxRequests int64 `json:"max_requests"`
	// Personas lists the persona handles the job may use.
	Personas []string `json:"personas,omitempty"`
	// Services lists the harness services the job may call through the
	// proxy, such as "model" for a plugin that drives an AI model.
	// ServiceRequests is the budget for those calls.
	Services        []string `json:"services,omitempty"`
	ServiceRequests int64    `json:"service_requests,omitempty"`
	IssuedAt        int64    `json:"iat"`
	Expires         int64    `json:"exp"`
}

// prefix marks a string as a ticket and names the format version.
const prefix = "slt1."

// Looks reports whether s has the shape of a ticket.
func Looks(s string) bool { return strings.HasPrefix(s, prefix) }

// Sign returns a ticket for the claims.
func Sign(key ed25519.PrivateKey, c Claims) (string, error) {
	switch {
	case len(key) != ed25519.PrivateKeySize:
		return "", errors.New("ticket: signing key is not an Ed25519 private key")
	case c.JobID == "" || c.App == "" || c.Env == "":
		return "", errors.New("ticket: job_id, app and env are required")
	case len(c.Hosts) == 0:
		return "", errors.New("ticket: at least one host is required")
	case c.MaxRequests <= 0:
		return "", errors.New("ticket: a request budget is required")
	case c.Expires <= c.IssuedAt:
		return "", errors.New("ticket: expiry must be after issue time")
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	body := prefix + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(key, []byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks a ticket against the trusted public keys and the clock, and
// returns its claims. maxTTL caps how long-lived a ticket may be, whatever
// its signer wrote.
func Verify(keys []ed25519.PublicKey, token string, now time.Time, maxTTL time.Duration) (Claims, error) {
	var c Claims
	if !Looks(token) {
		return c, errors.New("not a ticket")
	}
	body, sig, err := splitSigned(token)
	if err != nil {
		return c, err
	}
	if !signedByAny(keys, body, sig) {
		return c, errors.New("ticket signature is not valid")
	}
	payload, err := decodeExact(body[len(prefix):])
	if err != nil {
		return c, errors.New("ticket is malformed")
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, errors.New("ticket claims are malformed")
	}
	return c, checkClaims(c, now, maxTTL)
}

// splitSigned splits a ticket into the signed body and the decoded signature.
func splitSigned(token string) (string, []byte, error) {
	dot := strings.LastIndexByte(token, '.')
	if dot <= len(prefix) {
		return "", nil, errors.New("ticket is malformed")
	}
	body, sigPart := token[:dot], token[dot+1:]
	sig, err := decodeExact(sigPart)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", nil, errors.New("ticket is malformed")
	}
	return body, sig, nil
}

// signedByAny reports whether one of the trusted keys signed the body.
func signedByAny(keys []ed25519.PublicKey, body string, sig []byte) bool {
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, []byte(body), sig) {
			return true
		}
	}
	return false
}

// checkClaims checks verified claims against the clock and the lifetime
// cap, and that none of the required ones is missing.
func checkClaims(c Claims, now time.Time, maxTTL time.Duration) error {
	switch {
	case now.Unix() >= c.Expires:
		return errors.New("ticket has expired")
	case now.Unix()+60 < c.IssuedAt:
		return errors.New("ticket is not valid yet")
	case time.Duration(c.Expires-c.IssuedAt)*time.Second > maxTTL:
		return fmt.Errorf("ticket lifetime exceeds the %s limit", maxTTL)
	case c.JobID == "" || c.App == "" || c.Env == "" || len(c.Hosts) == 0 || c.MaxRequests <= 0:
		return errors.New("ticket claims are incomplete")
	}
	return nil
}

// decodeExact decodes base64 and accepts only the one spelling Issue writes.
// The decoder alone ignores line breaks and the unused bits of the last
// character, so one ticket would have many spellings, and the proxy, which
// keeps a job's budget under the ticket's text, would give each a new budget.
func decodeExact(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errors.New("not in canonical form")
	}
	return b, nil
}

// GenerateKey returns a new signing key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePublic and EncodePrivate render keys as single-line text files.
func EncodePublic(k ed25519.PublicKey) string {
	return "seamline-ticket-public " + base64.StdEncoding.EncodeToString(k) + "\n"
}

func EncodePrivate(k ed25519.PrivateKey) string {
	return "seamline-ticket-private " + base64.StdEncoding.EncodeToString(k.Seed()) + "\n"
}

func decode(text, kind string, size int) ([]byte, error) {
	fields := strings.Fields(text)
	if len(fields) != 2 || fields[0] != kind {
		return nil, fmt.Errorf("not a %s key", kind)
	}
	b, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("%s key is malformed", kind)
	}
	return b, nil
}

// ParsePublic reads a public key written by EncodePublic.
func ParsePublic(text string) (ed25519.PublicKey, error) {
	b, err := decode(text, "seamline-ticket-public", ed25519.PublicKeySize)
	return ed25519.PublicKey(b), err
}

// ParsePrivate reads a private key written by EncodePrivate.
func ParsePrivate(text string) (ed25519.PrivateKey, error) {
	b, err := decode(text, "seamline-ticket-private", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// LoadPublic and LoadPrivate read key files.
func LoadPublic(file string) (ed25519.PublicKey, error) {
	b, err := configsrc.Read(file)
	if err != nil {
		return nil, err
	}
	return ParsePublic(string(b))
}

func LoadPrivate(file string) (ed25519.PrivateKey, error) {
	b, err := configsrc.Read(file)
	if err != nil {
		return nil, err
	}
	return ParsePrivate(string(b))
}
