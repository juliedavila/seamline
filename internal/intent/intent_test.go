package intent

import (
	"encoding/json"
	"reflect"
	"testing"
)

// doc builds a small OpenAPI document. ops maps "method path" to its
// allowed list; nil means undeclared, and the "open" marker means no sign-in.
func doc(privileged []string, ops map[string][]string, open ...string) Document {
	isOpen := map[string]bool{}
	for _, o := range open {
		isOpen[o] = true
	}
	paths := map[string]map[string]any{}
	for key, allowed := range ops {
		var method, path string
		for i := range key {
			if key[i] == ' ' {
				method, path = key[:i], key[i+1:]
			}
		}
		op := map[string]any{}
		if !isOpen[key] {
			op["security"] = []any{map[string]any{"bearer": []any{}}}
		}
		if allowed != nil {
			op[AllowedPersonas] = allowed
		}
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path][method] = op
	}
	raw, _ := json.Marshal(map[string]any{"openapi": "3.0.3", "paths": paths, PrivilegedPersonas: privileged})
	d, err := Parse(raw)
	if err != nil {
		panic(err)
	}
	return d
}

func TestParse(t *testing.T) {
	d := doc([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "post /orders": nil, "get /healthz": nil}, "get /healthz")
	want := map[string]Operation{
		"GET /orders":  {Authenticated: true, Declared: true, Allowed: []string{"*"}},
		"POST /orders": {Authenticated: true},
		"GET /healthz": {},
	}
	if !reflect.DeepEqual(d.Operations, want) || !reflect.DeepEqual(d.Privileged, []string{"admin"}) || len(d.SHA256) != 64 {
		t.Fatalf("parsed %+v", d)
	}
	if got := d.Undeclared(); !reflect.DeepEqual(got, []string{"POST /orders"}) {
		t.Fatalf("undeclared %v", got)
	}
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("parsed a non-JSON document")
	}
}

func TestCompare(t *testing.T) {
	base := map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"admin"}, "get /reports": {"*"}, "get /legacy": nil}
	cases := map[string]struct {
		privileged []string
		ops        map[string][]string
		open       []string
		want       []Change
		newOps     []string
	}{
		"no change": {[]string{"admin"}, base, nil, nil, nil},
		"persona added": {[]string{"admin"},
			map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"admin", "support"}, "get /reports": {"*"}, "get /legacy": nil}, nil,
			[]Change{{Kind: PersonaAdded, Operation: "GET /admin/users", Personas: []string{"support"}}}, nil},
		"opened to everyone": {[]string{"admin"},
			map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"*"}, "get /reports": {"*"}, "get /legacy": nil}, nil,
			[]Change{{Kind: AnyAdded, Operation: "GET /admin/users"}}, nil},
		"declaration removed": {[]string{"admin"},
			map[string][]string{"get /orders": {"customer"}, "get /admin/users": nil, "get /reports": {"*"}, "get /legacy": nil}, nil,
			[]Change{{Kind: DeclarationRemoved, Operation: "GET /admin/users"}}, nil},
		"sign-in removed": {[]string{"admin"}, base, []string{"get /admin/users"},
			[]Change{{Kind: SignInRemoved, Operation: "GET /admin/users"}}, nil},
		"privileged persona added": {[]string{"admin", "support"}, base, nil,
			[]Change{{Kind: PrivilegedAdded, Personas: []string{"support"}}}, nil},
		"narrowing passes": {nil,
			map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"admin"}, "get /reports": {"admin"}, "get /legacy": nil}, nil, nil, nil},
		"declaring what was undeclared passes": {[]string{"admin"},
			map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"admin"}, "get /reports": {"*"}, "get /legacy": {"*"}}, nil, nil, nil},
		"naming a persona when everyone was allowed passes": {[]string{"admin"},
			map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"admin"}, "get /reports": {"*", "support"}, "get /legacy": nil}, nil, nil, nil},
		"new operation is reported, not flagged": {[]string{"admin"},
			map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"admin"}, "get /reports": {"*"}, "get /legacy": nil, "delete /orders": {"*"}}, nil,
			nil, []string{"DELETE /orders"}},
		"removed operation passes": {[]string{"admin"}, map[string][]string{"get /orders": {"customer"}}, nil, nil, nil},
	}
	old := doc([]string{"admin"}, base)
	for name, c := range cases {
		got := Compare(old, doc(c.privileged, c.ops, c.open...))
		if len(got.Widened) != len(c.want) || (len(c.want) > 0 && !reflect.DeepEqual(got.Widened, c.want)) {
			t.Errorf("%s: widened %+v, want %+v", name, got.Widened, c.want)
		}
		if len(got.NewOperations) != len(c.newOps) || (len(c.newOps) > 0 && !reflect.DeepEqual(got.NewOperations, c.newOps)) {
			t.Errorf("%s: new operations %v, want %v", name, got.NewOperations, c.newOps)
		}
	}
}

// TestSignInRules pins OpenAPI's rule for when an operation needs a session.
// Every component that reads intent goes through Parse, so this is the one
// place the rule is decided.
func TestSignInRules(t *testing.T) {
	cases := []struct {
		name          string
		root, op      string // JSON for the document's and the operation's "security"; "" leaves it out
		authenticated bool
	}{
		{"nothing declared", "", "", false},
		{"document requires a session", `[{"bearer":[]}]`, "", true},
		{"operation requires a session", "", `[{"bearer":[]}]`, true},
		{"operation opts out with an empty list", `[{"bearer":[]}]`, `[]`, false},
		{"an empty requirement makes the session optional", "", `[{"bearer":[]},{}]`, false},
		{"a malformed requirement does not make it optional", "", `[{"bearer":[]},"none"]`, true},
		{"security that is not a list requires nothing", "", `"bearer"`, false},
	}
	for _, c := range cases {
		op := `{`
		if c.op != "" {
			op += `"security":` + c.op
		}
		op += `}`
		raw := `{"paths":{"/orders":{"get":` + op + `}}`
		if c.root != "" {
			raw += `,"security":` + c.root
		}
		raw += `}`
		d, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := d.Operations["GET /orders"].Authenticated; got != c.authenticated {
			t.Errorf("%s: authenticated = %v, want %v", c.name, got, c.authenticated)
		}
	}
}

// A declaration that cannot be read is refused. Read as an empty list it
// would say "nobody may call this", and nobody is then tested against it.
func TestMalformedDeclarationsAreRefused(t *testing.T) {
	secured := `"security":[{"bearer":[]}]`
	for name, raw := range map[string]string{
		"allowed is a string":       `{"paths":{"/admin/users":{"get":{` + secured + `,"x-seamline-allowed-personas":"*"}}}}`,
		"allowed is an object":      `{"paths":{"/admin/users":{"get":{` + secured + `,"x-seamline-allowed-personas":{}}}}}`,
		"allowed holds a number":    `{"paths":{"/admin/users":{"get":{` + secured + `,"x-seamline-allowed-personas":["admin",7]}}}}`,
		"allowed holds an empty":    `{"paths":{"/admin/users":{"get":{` + secured + `,"x-seamline-allowed-personas":[""]}}}}`,
		"privileged is a string":    `{"x-seamline-privileged-personas":"admin","paths":{}}`,
		"paths is a list":           `{"paths":[]}`,
		"a path is a string":        `{"paths":{"/admin/users":"get"}}`,
		"an operation is not a map": `{"paths":{"/admin/users":{"get":true}}}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: parsed without an error", name)
		}
	}
}

// An authenticated operation that no test persona may call cannot be shown
// to work, so nobody else's access to it can be judged.
func TestUntestable(t *testing.T) {
	d := doc(nil, map[string][]string{
		"get /admin/users": {},        // open to nobody
		"get /admin/keys":  {"ghost"}, // open to a persona the harness does not have
		"get /orders":      {"*"},     // everyone
		"get /reports":     {"admin"}, // a real persona
		"post /orders":     nil,       // undeclared: reported elsewhere
		"get /healthz":     {},        // needs no session
	}, "get /healthz")
	personas := []string{"admin", "customer_basic"}
	if got := d.Untestable(personas); !reflect.DeepEqual(got, []string{"GET /admin/keys", "GET /admin/users"}) {
		t.Fatalf("untestable %v", got)
	}
	// Without the persona list only an empty declaration can be told apart.
	if got := d.Untestable(nil); !reflect.DeepEqual(got, []string{"GET /admin/users"}) {
		t.Fatalf("untestable, personas unknown: %v", got)
	}
}

// Claim: when an operation gains "*" and named personas in the same change,
// the widening is reported once, as opened to everyone. The names add
// nothing to "*", and listing them would read as a second, smaller change.
func TestOpeningToEveryoneIsReportedWithoutTheNamesAddedBesideIt(t *testing.T) {
	old := doc(nil, map[string][]string{"get /admin/users": {"admin"}})
	now := doc(nil, map[string][]string{"get /admin/users": {"admin", "*", "support"}})
	got := Compare(old, now)
	want := []Change{{Kind: AnyAdded, Operation: "GET /admin/users"}}
	if !reflect.DeepEqual(got.Widened, want) {
		t.Fatalf("widened %+v, want %+v", got.Widened, want)
	}
}
