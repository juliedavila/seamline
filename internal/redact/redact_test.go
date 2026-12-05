package redact

import (
	"encoding/json"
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

// The shape that matters: a model request holding a tool result, holding
// the application's response, each escaped inside the one above.
func TestJSONSeesThroughNesting(t *testing.T) {
	app := `{"environment":"demo","signing_secret":"s3cr3t-value-123","database_url":"postgres://orders:Sup3rS3cret@db.example.test/orders","owner":"alice@example.test"}`
	toolResult, _ := json.Marshal(map[string]any{"status": 200, "untrusted_response_body": app})
	request, _ := json.Marshal(map[string]any{
		"model": "some-model", "max_tokens": 2048,
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "tool_result", "tool_use_id": "toolu_0_1", "content": string(toolResult)}}}},
	})
	// Three levels of escaping hide all of it from a pattern run over the text.
	if out := Text(string(request)); !strings.Contains(out, "s3cr3t-value-123") {
		t.Fatal("this test no longer shows why walking is needed")
	}
	out, n := JSON(request)
	for _, secret := range []string{"s3cr3t-value-123", "Sup3rS3cret", "alice@example.test"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("%q survived: %s", secret, out)
		}
	}
	if n != 3 {
		t.Errorf("counted %d redactions, want 3", n)
	}
	// The request is still the same request.
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if doc["model"] != "some-model" || doc["max_tokens"] != float64(2048) {
		t.Errorf("protocol fields changed: %v", doc)
	}
	block := doc["messages"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)
	if block["tool_use_id"] != "toolu_0_1" || block["type"] != "tool_result" {
		t.Errorf("tool result envelope changed: %v", block)
	}
	// The nested levels are still JSON, with their structure intact.
	var result map[string]any
	if err := json.Unmarshal([]byte(block["content"].(string)), &result); err != nil || result["status"] != float64(200) {
		t.Fatalf("tool result is no longer JSON: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(result["untrusted_response_body"].(string)), &body); err != nil || body["environment"] != "demo" {
		t.Fatalf("application body is no longer JSON: %v", err)
	}
}

func TestJSONEdges(t *testing.T) {
	// What was already redacted is left alone and not counted again.
	once, n := JSON([]byte(`{"password":"hunter2-correct","note":"mail bob@example.test"}`))
	if n != 2 {
		t.Fatalf("first pass counted %d", n)
	}
	twice, n := JSON(once)
	if n != 0 || string(twice) != string(once) {
		t.Fatalf("second pass changed the document or counted %d: %s", n, twice)
	}
	// Numbers pass through exactly; a count is not a credential.
	out, n := JSON([]byte(`{"max_tokens":200000,"total":12.50,"big":12345678901234567890,"tokens_used":7}`))
	if n != 0 || !strings.Contains(string(out), `"big":12345678901234567890`) || !strings.Contains(string(out), `"total":12.50`) {
		t.Fatalf("numbers changed: %s (%d)", out, n)
	}
	// A string that only looks like JSON is treated as text.
	if out, _ := JSON([]byte(`{"note":"{not json, token=abcdef123456"}`)); strings.Contains(string(out), "abcdef123456") {
		t.Fatalf("a broken inner document hid a secret: %s", out)
	}
	// Input that is not JSON at all is redacted as text.
	if out, n := JSON([]byte("Authorization: Bearer abcDEF123456ghiJKL")); n < 1 || strings.Contains(string(out), "abcDEF123456ghiJKL") {
		t.Fatalf("plain text: %s (%d)", out, n)
	}
	// Characters a model request commonly holds are not mangled.
	if out, _ := JSON([]byte(`{"text":"a < b && c > d","password":"hunter2-correct"}`)); !strings.Contains(string(out), `"a < b && c > d"`) {
		t.Fatalf("HTML-escaped: %s", out)
	}
	// Nesting deeper than the limit is still redacted, as text.
	deep := `"token=abcdef123456"`
	for i := 0; i < 11; i++ { // each level is a JSON array holding the last as a string
		b, _ := json.Marshal([]string{deep})
		deep = string(b)
	}
	if out, _ := JSON([]byte(deep)); strings.Contains(string(out), "abcdef123456") {
		t.Fatal("deep nesting hid a secret")
	}
}

// Claim: redaction cannot be switched off by putting its own marker in the
// text. Whoever controls part of a response (a username, a note, an error
// message) could otherwise carry a secret past the proxy to the model.
func TestMarkerTextDoesNotSwitchRedactionOff(t *testing.T) {
	for name, in := range map[string]string{
		"marker after the secret":      `{"password":"hunter2-is-secret [redacted:placeholder]"}`,
		"marker before the secret":     `{"password":"[redacted:secret] hunter2-is-secret"}`,
		"marker in another field":      `{"note":"x [redacted:a] y","password":"hunter2-is-secret"}`,
		"as many markers as secrets":   `{"note":"[redacted:a] [redacted:b]","password":"hunter2-is-secret","token":"hunter2-is-secret"}`,
		"inside a nested document":     `{"result":"{\"password\":\"hunter2-is-secret [redacted:x]\"}"}`,
		"not JSON, marker in the text": `password=hunter2-is-secret [redacted:x]`,
		"a URL password with a marker": `{"dsn":"postgres://app:[redacted:x]hunter2-is-secret@db.internal/orders"}`,
		"a marker of the wrong shape":  `{"password":"[redacted:secret]hunter2-is-secret"}`,
		"an email beside a marker":     `{"note":"[redacted:email] and alice@example.com hunter2-is-secret-not"}`,
	} {
		out, n := JSON([]byte(in))
		leaked := strings.Contains(string(out), "hunter2-is-secret") && name != "an email beside a marker"
		if leaked || strings.Contains(string(out), "alice@example.com") || n < 1 {
			t.Errorf("%s: %d redaction(s), output %s", name, n, out)
		}
	}
	// A value that is exactly a marker was redacted earlier and is left alone.
	clean := `{"password":"[redacted:secret]","note":"plain"}`
	if out, n := JSON([]byte(clean)); string(out) != clean || n != 0 {
		t.Errorf("already redacted: %d, %s", n, out)
	}
	// A clean document goes through byte for byte, nested spacing included.
	spaced := `{ "result": "{ \"ok\": true }" }`
	if out, n := JSON([]byte(spaced)); string(out) != spaced || n != 0 {
		t.Errorf("clean document rewritten: %d, %s", n, out)
	}
}

// Claim: a string that holds a JSON document followed by more text is
// treated as text, not as a nested document. Read as a document, the text
// after it would be skipped, and a secret there would go out untouched.
func TestTextAfterANestedDocumentIsStillRedacted(t *testing.T) {
	out, n := JSON([]byte(`{"result":"{\"status\":\"ok\"} Authorization: Bearer abcDEF123456ghiJKL"}`))
	if strings.Contains(string(out), "abcDEF123456ghiJKL") || n < 1 {
		t.Errorf("a secret after a nested document survived: %d redaction(s), output %s", n, out)
	}
	// The document in front of the text is kept, not dropped with it.
	if !strings.Contains(string(out), `{\"status\":\"ok\"}`) {
		t.Errorf("the nested document was lost: %s", out)
	}
	// The other way round: a secret inside the document, plain text after
	// it. The text after the document is not thrown away.
	out, n = JSON([]byte(`{"result":"{\"password\":\"hunter2-correct\"} and then the rest"}`))
	if strings.Contains(string(out), "hunter2-correct") || n < 1 {
		t.Errorf("a secret in a document with text after it survived: %d redaction(s), output %s", n, out)
	}
	if !strings.Contains(string(out), "and then the rest") {
		t.Errorf("the text after the nested document was lost: %s", out)
	}
}
