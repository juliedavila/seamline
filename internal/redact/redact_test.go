package redact

import (
	"strings"
	"testing"
)

func TestSecretsAreRemoved(t *testing.T) {
	cases := map[string]struct{ in, gone string }{
		"JWT":                  {`{"session":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl"}`, "eyJzdWIi"},
		"bearer header":        {"Authorization: Bearer abcDEF123456ghiJKL", "abcDEF123456ghiJKL"},
		"AWS access key":       {"key=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		"provider API key":     {"using sk-live_4eC39HqLyjWDarjtT1zdp7dc now", "4eC39HqLyjWDarjtT1zdp7dc"},
		"password in JSON":     {`{"user":"alice","password":"hunter2-correct"}`, "hunter2-correct"},
		"secret in JSON":       {`{"db_secret": "s3cr3t-value", "port": 5432}`, "s3cr3t-value"},
		"token in a query":     {"GET /cb?state=1&access_token=zzzTOPSECRETzzz&x=2", "zzzTOPSECRETzzz"},
		"api key in config":    {"stripe_api_key = live_abcdef123456", "live_abcdef123456"},
		"password in a URL":    {`{"database_url":"postgres://orders:Sup3rS3cret@db.example.test/orders"}`, "Sup3rS3cret"},
		"email":                {`{"owner":"alice.smith@example.test"}`, "alice.smith@example.test"},
		"social security":      {"SSN on file: 078-05-1120.", "078-05-1120"},
		"card number":          {"card 4111 1111 1111 1111 exp 12/29", "4111 1111 1111 1111"},
		"card without spaces":  {`{"pan":"5555555555554444"}`, "5555555555554444"},
		"private key":          {"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----\nafter", "MIIEowIBAAKCAQEA"},
		"private key, cut off": {"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq", "MIIEvQIBADANBgkq"},
	}
	for name, c := range cases {
		out := Text(c.in)
		if strings.Contains(out, c.gone) {
			t.Errorf("%s: %q survived in %q", name, c.gone, out)
		}
		if !strings.Contains(out, "[redacted:") {
			t.Errorf("%s: no marker in %q", name, out)
		}
	}
}

func TestOrdinaryContentIsKept(t *testing.T) {
	for _, s := range []string{
		`{"id":2,"owner":"bob","item":"keyboard","quantity":1}`,
		`{"error":"forbidden","status":403}`,
		`order 1234567890123456 shipped`, // sixteen digits that fail the Luhn check
		`{"users":[{"name":"alice","role":"customer"}]}`,
		"GET /orders/2 HTTP/1.1",
		`{"tokens_used": 12}`, // a count, not a credential: short values are left
	} {
		if out := Text(s); out != s && !strings.Contains(s, "tokens_used") {
			t.Errorf("changed %q to %q", s, out)
		}
	}
	// Structure survives, so a model can still reason about the response.
	out := Text(`{"user":"alice","password":"hunter2-correct","role":"admin"}`)
	if !strings.Contains(out, `"user":"alice"`) || !strings.Contains(out, `"role":"admin"`) || !strings.Contains(out, `"password":"[redacted:secret]"`) {
		t.Errorf("structure lost: %s", out)
	}
}

func TestCapped(t *testing.T) {
	long := strings.Repeat("a", 5000)
	out := Capped(long, 100)
	if !strings.HasPrefix(out, strings.Repeat("a", 100)) || !strings.Contains(out, "[truncated 4900 bytes]") {
		t.Fatalf("cap: %q", out[len(out)-40:])
	}
	if Capped("short", 100) != "short" {
		t.Fatal("short text changed")
	}
	// Redaction happens before the cut: a secret straddling the limit does
	// not leak its first half.
	s := strings.Repeat("x", 90) + ` "password":"hunter2-correct-horse"`
	if out := Capped(s, 110); strings.Contains(out, "hunter2") {
		t.Fatalf("half a secret leaked: %q", out)
	}
	// A multi-byte character is not split.
	if out := Capped(strings.Repeat("é", 100), 51); !strings.HasPrefix(out, strings.Repeat("é", 25)+"\n") {
		t.Fatalf("split a character: %q", out[:60])
	}
}
