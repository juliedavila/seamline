package spec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const specDir = "../../spec"

func load(t *testing.T, path string) any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return v
}

var names = []string{"job", "plugin", "finding", "environment", "run"}

func TestSchemasUseOnlySupportedKeywords(t *testing.T) {
	for _, n := range names {
		if problems := CheckSchema(load(t, filepath.Join(specDir, n+".schema.json"))); len(problems) > 0 {
			t.Errorf("%s.schema.json:\n  %s", n, strings.Join(problems, "\n  "))
		}
	}
}

func TestExamplesAreValid(t *testing.T) {
	for _, n := range names {
		schema := load(t, filepath.Join(specDir, n+".schema.json"))
		example := load(t, filepath.Join(specDir, "examples", n+".json"))
		if errs := Validate(schema, example); len(errs) > 0 {
			t.Errorf("examples/%s.json:\n  %s", n, strings.Join(errs, "\n  "))
		}
	}
}

// set returns a deep copy of doc with the value at path replaced, or removed
// when value is the remove marker.
type removeMarker struct{}

func set(doc any, value any, path ...string) any {
	b, _ := json.Marshal(doc)
	var out any
	_ = json.Unmarshal(b, &out)
	node := out.(map[string]any)
	for _, p := range path[:len(path)-1] {
		node = node[p].(map[string]any)
	}
	last := path[len(path)-1]
	if _, remove := value.(removeMarker); remove {
		delete(node, last)
	} else {
		node[last] = value
	}
	return out
}

func TestInvariantsAndRulesAreEnforced(t *testing.T) {
	cases := []struct {
		name   string
		schema string
		change func(doc any) any
	}{
		{"job: production environment refused", "job", func(d any) any { return set(d, "production", "release", "env") }},
		{"job: missing budget", "job", func(d any) any { return set(d, removeMarker{}, "budget") }},
		{"job: unknown field such as an inline token", "job", func(d any) any { return set(d, "abc", "session_token") }},
		{"job: OpenAPI document must be a file, not a URL on the app", "job", func(d any) any { return set(d, "https://app.example.test/openapi.json", "target", "openapi") }},
		{"job: persona must be a handle", "job", func(d any) any { return set(d, []any{"Bearer abc.def"}, "personas") }},
		{"plugin: unknown kind", "plugin", func(d any) any { return set(d, "exploit", "kind") }},
		{"plugin: egress cannot be empty", "plugin", func(d any) any { return set(d, []any{}, "egress") }},
		{"finding: wrong class", "finding", func(d any) any { return set(d, float64(2004), "class_uid") }},
		{"finding: missing auth proof", "finding", func(d any) any { return set(d, removeMarker{}, "unmapped", "seamline", "auth_proof") }},
		{"finding: malformed CWE", "finding", func(d any) any {
			return set(d, []any{map[string]any{"title": "x", "cwe": map[string]any{"uid": "639"}}}, "vulnerabilities")
		}},
		{"environment: production trusts the test realm", "environment", func(d any) any { return set(d, true, "identity", "production_trusts_test_realm") }},
		{"environment: route to production exists", "environment", func(d any) any { return set(d, true, "network", "route_to_production") }},
		{"environment: plugins can bypass the proxy", "environment", func(d any) any { return set(d, false, "network", "plugin_egress_only_via_proxy") }},
		{"environment: no non-production issuer", "environment", func(d any) any { return set(d, []any{}, "identity", "non_production_issuers") }},
		{"environment: secret written into the profile", "environment", func(d any) any { return set(d, false, "secrets", "references_only") }},
	}
	for _, c := range cases {
		schema := load(t, filepath.Join(specDir, c.schema+".schema.json"))
		example := load(t, filepath.Join(specDir, "examples", c.schema+".json"))
		if errs := Validate(schema, c.change(example)); len(errs) == 0 {
			t.Errorf("%s: expected a validation error", c.name)
		}
	}
}

func TestCheckSchemaFlagsUnsupportedKeywords(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"a": map[string]any{"oneOf": []any{}},
	}}
	if got := CheckSchema(schema); len(got) != 1 || !strings.Contains(got[0], "oneOf") {
		t.Fatalf("got %v", got)
	}
}
