package schemathesis

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// The fixture is a trimmed report recorded from Schemathesis 4.34.4 running
// against the demo API through the scope proxy.
func TestParseReport(t *testing.T) {
	f, err := os.Open("testdata/report.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := ParseReport(f)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Version != "4.34.4" || rep.Operations != 6 || rep.StopReason != "completed" {
		t.Fatalf("report header: %+v", rep)
	}
	if len(rep.Failures) != 1 {
		t.Fatalf("got %d failures, want 1", len(rep.Failures))
	}
	fl := rep.Failures[0]
	if fl.Operation != "POST /orders" || fl.Check != "not_a_server_error" || fl.Code != "ST101" || fl.Status != 500 {
		t.Fatalf("failure: %+v", fl)
	}
	if fl.Method != http.MethodPost || !strings.HasSuffix(fl.URI, "/orders") || fl.ContentType != "application/json" {
		t.Fatalf("request: %s %s (%s)", fl.Method, fl.URI, fl.ContentType)
	}
	if !strings.Contains(string(fl.Body), `"quantity": 0`) || !strings.Contains(string(fl.Response), "internal error") {
		t.Fatalf("bodies were not decoded: %q / %q", fl.Body, fl.Response)
	}
}

func TestParseReportNamesTheOperationOfAStatefulFailure(t *testing.T) {
	line := `{"ScenarioFinished":{"status":"failure","recorder":{"label":"Stateful tests",` +
		`"checks":{"a":[{"name":"not_a_server_error","status":"failure","failure_info":{"failure":{"code":"ST101","operation":"POST /orders"}}}],` +
		`"b":[{"name":"not_a_server_error","status":"failure","failure_info":{"failure":{"code":"ST101"}}}],` +
		`"c":[{"name":"not_a_server_error","status":"success"}]},` +
		`"interactions":{"a":{"request":{"method":"POST","uri":"http://app.example.test/orders"},"response":{"status_code":500}},` +
		`"b":{"request":{"method":"GET","uri":"http://app.example.test/orders/7?x=1"},"response":{"status_code":502}},` +
		`"c":{"request":{"method":"GET","uri":"http://app.example.test/orders"},"response":{"status_code":200}}}}}}`
	rep, err := ParseReport(strings.NewReader(line + "\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Failures) != 2 {
		t.Fatalf("got %d failures, want 2: %+v", len(rep.Failures), rep.Failures)
	}
	if rep.Failures[0].Operation != "POST /orders" {
		t.Errorf("named operation: %q", rep.Failures[0].Operation)
	}
	if rep.Failures[1].Operation != "GET /orders/7" {
		t.Errorf("fallback to the request: %q", rep.Failures[1].Operation)
	}
	if rep.StopReason != "" {
		t.Errorf("a report with no EngineFinished must have no stop reason")
	}
}

func TestCleanEnvDropsInheritedProxies(t *testing.T) {
	got := cleanEnv([]string{"PATH=/bin", "HTTPS_PROXY=http://elsewhere:1", "http_proxy=http://elsewhere:2", "No_Proxy=*", "HOME=/x"})
	if strings.Join(got, ",") != "PATH=/bin,HOME=/x" {
		t.Fatalf("got %v", got)
	}
}
