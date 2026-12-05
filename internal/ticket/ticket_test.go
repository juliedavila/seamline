package ticket

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func claims(now time.Time) Claims {
	return Claims{JobID: "j1", App: "orders-api", Env: "staging", Hosts: []string{"orders.example.test:443"},
		MaxRequests: 100, Personas: []string{"admin"}, IssuedAt: now.Unix(), Expires: now.Add(10 * time.Minute).Unix()}
}

func TestSignAndVerify(t *testing.T) {
	pub, priv, _ := GenerateKey()
	otherPub, _, _ := GenerateKey()
	now := time.Now()
	tok, err := Sign(priv, claims(now))
	if err != nil {
		t.Fatal(err)
	}
	// A second trusted key (rotation) does not get in the way.
	c, err := Verify([]ed25519.PublicKey{otherPub, pub}, tok, now, time.Hour)
	if err != nil || c.JobID != "j1" || c.Hosts[0] != "orders.example.test:443" || c.Personas[0] != "admin" {
		t.Fatalf("claims %+v err %v", c, err)
	}
	if strings.ContainsAny(tok, ":@/ ") {
		t.Fatal("ticket is not safe to use as a proxy password in a URL")
	}
}

func TestVerifyRejects(t *testing.T) {
	pub, priv, _ := GenerateKey()
	_, otherPriv, _ := GenerateKey()
	now := time.Now()
	good, _ := Sign(priv, claims(now))
	forged, _ := Sign(otherPriv, claims(now))

	// The same signature over edited claims.
	edited := claims(now)
	edited.Hosts = []string{"prod.example.com:443"}
	payload, _ := json.Marshal(edited)
	tampered := prefix + base64.RawURLEncoding.EncodeToString(payload) + good[strings.LastIndexByte(good, '.'):]

	long := claims(now)
	long.Expires = now.Add(48 * time.Hour).Unix()
	longLived, _ := Sign(priv, long)

	cases := map[string]struct {
		token string
		at    time.Time
		want  string
	}{
		"signed by an unknown key": {forged, now, "signature"},
		"tampered claims":          {tampered, now, "signature"},
		"expired":                  {good, now.Add(11 * time.Minute), "expired"},
		"issued in the future":     {good, now.Add(-5 * time.Minute), "not valid yet"},
		"lifetime over the limit":  {longLived, now, "lifetime"},
		"plain token":              {"demo-job-token", now, "not a ticket"},
		"truncated":                {good[:len(good)-4], now, ""},
		"no signature":             {good[:strings.LastIndexByte(good, '.')], now, ""},
	}
	for name, c := range cases {
		_, err := Verify([]ed25519.PublicKey{pub}, c.token, c.at, time.Hour)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", name, err, c.want)
		}
	}
	if _, err := Verify(nil, good, now, time.Hour); err == nil {
		t.Error("accepted with no trusted keys")
	}
}

func TestSignRefusesIncompleteClaims(t *testing.T) {
	_, priv, _ := GenerateKey()
	now := time.Now()
	for name, mutate := range map[string]func(*Claims){
		"no job":     func(c *Claims) { c.JobID = "" },
		"no hosts":   func(c *Claims) { c.Hosts = nil },
		"no budget":  func(c *Claims) { c.MaxRequests = 0 },
		"no expiry":  func(c *Claims) { c.Expires = 0 },
		"no app/env": func(c *Claims) { c.Env = "" },
	} {
		c := claims(now)
		mutate(&c)
		if _, err := Sign(priv, c); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestKeyFilesRoundTrip(t *testing.T) {
	pub, priv, _ := GenerateKey()
	pub2, err1 := ParsePublic(EncodePublic(pub))
	priv2, err2 := ParsePrivate(EncodePrivate(priv))
	if err1 != nil || err2 != nil || !pub.Equal(pub2) || !priv.Equal(priv2) {
		t.Fatalf("round trip failed: %v %v", err1, err2)
	}
	// A private key file is never accepted where a public key is expected.
	if _, err := ParsePublic(EncodePrivate(priv)); err == nil {
		t.Fatal("private key parsed as public")
	}
}

// respell returns other ways to write the same ticket that a lenient base64
// decoder reads as the same bytes.
func respell(tok string) map[string]string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	flipped := func(s string) string {
		i := strings.IndexByte(alphabet, s[len(s)-1])
		return s[:len(s)-1] + string(alphabet[i^1])
	}
	dot := strings.LastIndexByte(tok, '.')
	return map[string]string{
		"spare bits set in the signature":  flipped(tok),
		"a line break in the signature":    tok[:len(tok)-3] + "\n" + tok[len(tok)-3:],
		"a carriage return in the payload": tok[:dot-3] + "\r" + tok[dot-3:],
		"padding on the signature":         tok + "==",
	}
}

// Claim: a ticket has exactly one spelling. The proxy keeps a job's request
// budget under the ticket's text, so a second accepted spelling would be a
// second budget.
func TestATicketHasOneSpelling(t *testing.T) {
	pub, priv, _ := GenerateKey()
	now := time.Now()
	tok, err := Sign(priv, claims(now))
	if err != nil {
		t.Fatal(err)
	}
	for name, alias := range respell(tok) {
		if alias == tok {
			t.Fatalf("%s: the test did not change the ticket", name)
		}
		if _, err := Verify([]ed25519.PublicKey{pub}, alias, now, time.Hour); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Claim: a ticket whose signature has the wrong length is refused as
// malformed, before any key is tried against it.
func TestASignatureOfTheWrongLengthIsMalformed(t *testing.T) {
	pub, priv, _ := GenerateKey()
	now := time.Now()
	tok, err := Sign(priv, claims(now))
	if err != nil {
		t.Fatal(err)
	}
	dot := strings.LastIndexByte(tok, '.')
	sig, err := base64.RawURLEncoding.DecodeString(tok[dot+1:])
	if err != nil {
		t.Fatal(err)
	}
	for name, wrong := range map[string][]byte{
		"one byte short": sig[:len(sig)-1],
		"one byte long":  append(append([]byte{}, sig...), 0),
		"empty":          {},
	} {
		alias := tok[:dot+1] + base64.RawURLEncoding.EncodeToString(wrong)
		_, err := Verify([]ed25519.PublicKey{pub}, alias, now, time.Hour)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if err.Error() != "ticket is malformed" {
			t.Errorf("%s: error %q, want %q", name, err, "ticket is malformed")
		}
	}
}
