package nuclei

import (
	"net/http"
	"strings"
	"testing"
)

func TestParseResults(t *testing.T) {
	lines := strings.Join([]string{
		// A match with the classification as a list and a raw request and response.
		`{"template-id":"exposed-debug-config","info":{"name":"Debug configuration endpoint exposed","severity":"high","description":"Config exposed.","classification":{"cve-id":null,"cwe-id":["cwe-200"]}},"type":"http","matched-at":"http://app.example.test/debug/config","request":"GET /debug/config HTTP/1.1\r\nHost: app.example.test\r\n\r\n","response":"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}","matcher-status":true}`,
		// Classification as a plain string, a POST, no matcher-status field.
		`{"template-id":"weak-login","info":{"name":"Weak login","severity":"critical","classification":{"cwe-id":"CWE-287"}},"matched-at":"https://app.example.test/login?next=%2F","request":"POST /login HTTP/1.1\r\n\r\n","response":"HTTP/2 302 Found\r\n\r\n"}`,
		// No classification, no name, only a url.
		`{"template-id":"tech-detect","info":{"severity":"info"},"url":"http://app.example.test"}`,
		// Not a match: must be ignored.
		`{"template-id":"missed","info":{"name":"Missed","severity":"high"},"matched-at":"http://app.example.test/x","matcher-status":false}`,
		``,
	}, "\n")
	got, err := ParseResults(strings.NewReader(lines))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d results, want 3: %+v", len(got), got)
	}
	a, b, c := got[0], got[1], got[2]
	if a.TemplateID != "exposed-debug-config" || a.CWE != "CWE-200" || a.Method != http.MethodGet || a.Status != 200 || pathOf(a.MatchedAt) != "/debug/config" {
		t.Errorf("first result: %+v", a)
	}
	if b.CWE != "CWE-287" || b.Method != http.MethodPost || b.Status != 302 || pathOf(b.MatchedAt) != "/login" || severityID(b.Severity) != 5 {
		t.Errorf("second result: %+v", b)
	}
	if c.CWE != "" || c.Name != "tech-detect" || c.Method != http.MethodGet || pathOf(c.MatchedAt) != "/" || severityID(c.Severity) != 1 {
		t.Errorf("third result: %+v", c)
	}
}

func TestParseResultsRejectsGarbage(t *testing.T) {
	if _, err := ParseResults(strings.NewReader("not json\n")); err == nil {
		t.Fatal("expected an error for a non-JSON line")
	}
}

func TestCleanEnv(t *testing.T) {
	got := cleanEnv([]string{"PATH=/bin", "HTTPS_PROXY=http://elsewhere:1", "HOME=/root", "all_proxy=x", "LANG=C"})
	if strings.Join(got, ",") != "PATH=/bin,LANG=C" {
		t.Fatalf("got %v", got)
	}
}
