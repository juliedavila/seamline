// Package oidc holds the small amount of OpenID Connect that Seamline needs:
// reading a token's claims and verifying an RS256 signature against an
// issuer's published keys. It has no dependencies.
package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Claims are the token fields Seamline reads.
type Claims struct {
	Issuer      string `json:"iss"`
	Subject     string `json:"sub"`
	AuthorizedP string `json:"azp"`
	Expires     int64  `json:"exp"`
	NotBefore   int64  `json:"nbf"`
	Username    string `json:"preferred_username"`
	RealmAccess struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

// HasRole reports whether the token carries a realm role.
func (c Claims) HasRole(role string) bool {
	for _, r := range c.RealmAccess.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// ExpiresAt is the token's expiry time.
func (c Claims) ExpiresAt() time.Time { return time.Unix(c.Expires, 0) }

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

func split(token string) (h header, c Claims, signed string, sig []byte, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return h, c, "", nil, errors.New("token is not a JWT")
	}
	rawH, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	rawC, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return h, c, "", nil, errors.New("token is not valid base64url")
	}
	if json.Unmarshal(rawH, &h) != nil || json.Unmarshal(rawC, &c) != nil {
		return h, c, "", nil, errors.New("token header or claims are not JSON")
	}
	return h, c, parts[0] + "." + parts[1], sig, nil
}

// Unverified reads a token's claims WITHOUT checking its signature. Use it
// only to decide where a token came from when the token arrived over a
// channel that is already trusted, never to decide whether to accept one.
func Unverified(token string) (Claims, error) {
	_, c, _, _, err := split(token)
	return c, err
}

// Verifier checks tokens from one issuer.
type Verifier struct {
	Issuer   string       // required: the only issuer accepted
	ClientID string       // when set, the token's azp must match
	Audience string       // when set, the token's aud must include it
	HTTP     *http.Client // nil means a client with a 10 second timeout

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

// Verify checks signature, issuer, expiry and authorized party, and returns
// the claims.
func (v *Verifier) Verify(token string) (Claims, error) {
	h, c, signed, sig, err := split(token)
	if err != nil {
		return c, err
	}
	if h.Alg != "RS256" {
		return c, fmt.Errorf("unsupported signing algorithm %q", h.Alg)
	}
	// Issuer first: a token from elsewhere is refused before any key lookup.
	if c.Issuer != v.Issuer {
		return c, fmt.Errorf("token issuer %q is not trusted", c.Issuer)
	}
	key, err := v.key(h.Kid)
	if err != nil {
		return c, err
	}
	sum := sha256.Sum256([]byte(signed))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return c, errors.New("token signature is not valid")
	}
	now := time.Now().Unix()
	if c.Expires == 0 {
		return c, errors.New("token has no expiry")
	}
	if now >= c.Expires {
		return c, errors.New("token has expired")
	}
	if c.NotBefore != 0 && now+30 < c.NotBefore {
		return c, errors.New("token is not valid yet")
	}
	if v.ClientID != "" && c.AuthorizedP != v.ClientID {
		return c, fmt.Errorf("token was issued to %q, not this client", c.AuthorizedP)
	}
	if v.Audience != "" {
		raw, err := rawClaims(token)
		if err != nil || !audienceIncludes(raw["aud"], v.Audience) {
			return c, errors.New("token is for another audience")
		}
	}
	return c, nil
}

// VerifyClaims verifies a token like Verify and returns every claim, for
// issuers whose claims go beyond the ones Claims names.
func (v *Verifier) VerifyClaims(token string) (map[string]any, error) {
	if _, err := v.Verify(token); err != nil {
		return nil, err
	}
	return rawClaims(token)
}

func rawClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("token is not valid base64url")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("token claims are not JSON")
	}
	return claims, nil
}

// audienceIncludes handles both forms of the aud claim: one string or a list.
func audienceIncludes(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func (v *Verifier) client() *http.Client {
	if v.HTTP != nil {
		return v.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// key returns the issuer's signing key with the given ID, fetching the key
// set when the ID is unknown, at most once every ten seconds. The fetched
// set serves every caller, so no one caller's context ends the fetch; the
// client's timeout bounds it.
func (v *Verifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	// A cached key is trusted for an hour. After that the issuer is asked
	// again, so a key it has withdrawn stops being accepted. If the issuer
	// cannot be reached the old set serves for up to a day.
	if v.keys != nil && time.Since(v.fetched) > keyTTL {
		if keys, err := FetchKeys(context.Background(), v.client(), v.Issuer); err == nil {
			v.keys, v.fetched = keys, time.Now()
		} else if time.Since(v.fetched) > keyStaleLimit {
			v.keys = nil
			return nil, fmt.Errorf("fetch issuer keys: %w", err)
		}
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if time.Since(v.fetched) < 10*time.Second && v.keys != nil {
		return nil, errors.New("token is signed with a key the issuer does not publish")
	}
	keys, err := FetchKeys(context.Background(), v.client(), v.Issuer)
	if err != nil {
		return nil, fmt.Errorf("fetch issuer keys: %w", err)
	}
	v.keys, v.fetched = keys, time.Now()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("token is signed with a key the issuer does not publish")
}

// How long a fetched key set is used before the issuer is asked again, and
// how long it may still serve when the issuer cannot be reached.
var (
	keyTTL        = time.Hour
	keyStaleLimit = 24 * time.Hour
)

// Discovery is the part of an issuer's metadata Seamline uses.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// get sends a GET that ends when ctx does.
func get(ctx context.Context, c *http.Client, target string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// Discover fetches an issuer's metadata and checks it names the same issuer.
func Discover(ctx context.Context, c *http.Client, issuer string) (Discovery, error) {
	var d Discovery
	resp, err := get(ctx, c, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return d, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return d, fmt.Errorf("discovery returned status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return d, err
	}
	if d.Issuer != issuer {
		return d, fmt.Errorf("discovery names issuer %q, expected %q", d.Issuer, issuer)
	}
	return d, nil
}

// FetchKeys returns the issuer's RSA signing keys by key ID.
func FetchKeys(ctx context.Context, c *http.Client, issuer string) (map[string]*rsa.PublicKey, error) {
	d, err := Discover(ctx, c, issuer)
	if err != nil {
		return nil, err
	}
	resp, err := get(ctx, c, d.JWKSURI)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("key set returned status %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(n) == 0 || len(e) == 0 {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	return out, nil
}
