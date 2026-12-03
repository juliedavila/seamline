package intent

import "testing"

// Claim: an extension field in the paths section, which OpenAPI allows and
// code generators write, does not make the document unreadable, and is not
// taken for a path. Anything else there that is not an object is refused.
func TestExtensionFieldsUnderPathsAreNotPaths(t *testing.T) {
	doc, err := Parse([]byte(`{"paths": {
		"x-codegen-contextRoot": "/apis/registry/v3",
		"x-notes": {"get": {"x-seamline-allowed-personas": ["admin"]}},
		"/groups": {"get": {"security": [{"oidc": []}]}}
	}}`))
	if err != nil {
		t.Fatalf("a document with extension fields under paths was refused: %v", err)
	}
	if len(doc.Operations) != 1 {
		t.Fatalf("operations: %v, want only GET /groups", doc.Operations)
	}
	if op, ok := doc.Operations["GET /groups"]; !ok || !op.Authenticated {
		t.Errorf("GET /groups: %+v", op)
	}
	for _, bad := range []string{
		`{"paths": {"/groups": "oops"}}`,
		`{"paths": {"groups": "oops"}}`,
		`{"paths": {"X-upper": "oops"}}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}
