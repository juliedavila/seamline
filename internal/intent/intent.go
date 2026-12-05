// Package intent reads the authorization intent an app declares in its
// OpenAPI document and says how it changed between two releases.
//
// The app team writes the declaration, because only it knows who is meant
// to reach what. The harness decides what happens when the declaration
// changes: narrowing passes, widening is flagged for review.
package intent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Extensions that carry intent.
const (
	AllowedPersonas    = "x-seamline-allowed-personas"
	PrivilegedPersonas = "x-seamline-privileged-personas"
	// OwnerField names the field of a resource that holds its owner's
	// identity. Declaring it also declares that only the owner, and
	// privileged personas, may write to a resource.
	OwnerField = "x-seamline-owner-field"
	// Any is the allowed-persona entry that means every signed-in persona.
	Any = "*"
)

// Operation is one operation's declared intent.
type Operation struct {
	// Authenticated says the document requires a session for the operation.
	Authenticated bool `json:"authenticated"`
	// Declared says the operation carries an allowed-personas list.
	Declared bool     `json:"declared"`
	Allowed  []string `json:"allowed,omitempty"`
}

// Document is the intent in one OpenAPI document.
type Document struct {
	SHA256     string               `json:"sha256"`
	Privileged []string             `json:"privileged,omitempty"`
	OwnerField string               `json:"owner_field,omitempty"`
	Operations map[string]Operation `json:"operations"` // by "METHOD /path"
}

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// Parse reads the intent from an OpenAPI document.
func Parse(raw []byte) (Document, error) {
	sum := sha256.Sum256(raw)
	d := Document{SHA256: hex.EncodeToString(sum[:]), Operations: map[string]Operation{}}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return d, fmt.Errorf("OpenAPI document is not JSON: %w", err)
	}
	var err error
	if d.Privileged, err = stringList(doc[PrivilegedPersonas]); err != nil {
		return d, fmt.Errorf("%s: %w", PrivilegedPersonas, err)
	}
	if v, present := doc[OwnerField]; present {
		name, isString := v.(string)
		if !isString || name == "" {
			return d, fmt.Errorf("%s: must be the name of a field", OwnerField)
		}
		d.OwnerField = name
	}
	paths, ok := doc["paths"].(map[string]any)
	if _, present := doc["paths"]; present && !ok {
		return d, errors.New("OpenAPI document: paths is not an object")
	}
	for path, item := range paths {
		// OpenAPI lets any object carry "x-" extension fields, and code
		// generators put them here. They are not paths. Nothing else is
		// skipped: a real path always starts with "/".
		if strings.HasPrefix(path, "x-") {
			continue
		}
		if err := readPath(doc, path, item, d.Operations); err != nil {
			return d, err
		}
	}
	return d, nil
}

// readPath reads the operations of one path into ops, by "METHOD /path".
func readPath(doc map[string]any, path string, item any, ops map[string]Operation) error {
	byMethod, ok := item.(map[string]any)
	if !ok {
		return fmt.Errorf("OpenAPI document: path %s is not an object", path)
	}
	for _, m := range methods {
		raw, present := byMethod[m]
		if !present {
			continue
		}
		o, err := readOperation(doc, path, m, raw)
		if err != nil {
			return err
		}
		ops[strings.ToUpper(m)+" "+path] = o
	}
	return nil
}

// readOperation reads the intent of one operation: whether it needs a
// session, and who it says may call it.
func readOperation(doc map[string]any, path, m string, raw any) (Operation, error) {
	op, ok := raw.(map[string]any)
	if !ok {
		return Operation{}, fmt.Errorf("OpenAPI document: %s %s is not an object", strings.ToUpper(m), path)
	}
	o := Operation{Authenticated: requiresAuth(doc, op)}
	if v, declared := op[AllowedPersonas]; declared {
		// A declaration that cannot be read is refused. Reading it as
		// an empty list would take the operation out of every check.
		allowed, err := stringList(v)
		if err != nil {
			return Operation{}, fmt.Errorf("%s %s: %s: %w", strings.ToUpper(m), path, AllowedPersonas, err)
		}
		o.Declared, o.Allowed = true, allowed
	}
	return o, nil
}

// requiresAuth applies OpenAPI's rule: an operation's own security list
// wins over the document's, and an empty list or an empty requirement means
// no session is needed.
func requiresAuth(doc, op map[string]any) bool {
	sec, ok := op["security"]
	if !ok {
		sec, ok = doc["security"]
	}
	list, _ := sec.([]any)
	if !ok || len(list) == 0 {
		return false
	}
	for _, req := range list {
		// Only an empty requirement object makes the session optional. A
		// malformed entry does not: reading it as "no session needed" would
		// take the operation out of every authorization check.
		if m, isObject := req.(map[string]any); isObject && len(m) == 0 {
			return false
		}
	}
	return true
}

// stringList reads a list of persona handles. Anything else is an error:
// a string, a number or a list holding either is never read as "nobody".
func stringList(v any) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("must be a list of persona names")
	}
	var out []string
	for _, item := range list {
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, errors.New("must be a list of persona names")
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

// Untestable lists authenticated operations whose declaration names no
// persona the harness can sign in as. Nobody can reach such an operation
// to show that it works, so access by others cannot be judged and the
// operation drops out of authorization testing. personas are the app's test
// identities; nil means they are not known, and only an empty list counts.
func (d Document) Untestable(personas []string) []string {
	var out []string
	for name, op := range d.Operations {
		if !op.Authenticated || !op.Declared || contains(op.Allowed, Any) {
			continue
		}
		reachable := false
		for _, p := range op.Allowed {
			if personas == nil || contains(personas, p) {
				reachable = true
			}
		}
		if !reachable {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Undeclared lists authenticated operations with no allowed-personas list.
func (d Document) Undeclared() []string {
	var out []string
	for name, op := range d.Operations {
		if op.Authenticated && !op.Declared {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Kinds of widening.
const (
	PersonaAdded       = "persona_added"       // an allowed list gained a persona
	AnyAdded           = "any_persona_added"   // an allowed list gained "*"
	DeclarationRemoved = "declaration_removed" // an operation lost its allowed list
	SignInRemoved      = "sign_in_removed"     // an operation stopped requiring a session
	PrivilegedAdded    = "privileged_added"    // a persona became privileged
	OwnerFieldChanged  = "owner_field_changed" // the owner field was removed or renamed
)

// Change is one way the new document allows more than the old one.
type Change struct {
	Kind      string   `json:"kind"`
	Operation string   `json:"operation,omitempty"`
	Personas  []string `json:"personas,omitempty"`
}

// Diff is how intent changed between two documents.
type Diff struct {
	// Widened lists every way the new document allows more than the old.
	// Narrowing is not listed: it needs nobody's approval.
	Widened []Change `json:"widened"`
	// NewOperations did not exist before, so there is nothing to compare
	// them with. They are reported, not flagged.
	NewOperations []string `json:"new_operations"`
}

// Compare says how the new document widens the old one.
func Compare(old, new Document) Diff {
	diff := Diff{Widened: []Change{}, NewOperations: []string{}}
	if added := minus(new.Privileged, old.Privileged); len(added) > 0 {
		diff.Widened = append(diff.Widened, Change{Kind: PrivilegedAdded, Personas: added})
	}
	// Without the field, or with a different one, writes by someone other
	// than the owner are no longer checked the way they were.
	if old.OwnerField != "" && new.OwnerField != old.OwnerField {
		diff.Widened = append(diff.Widened, Change{Kind: OwnerFieldChanged})
	}
	names := make([]string, 0, len(new.Operations))
	for name := range new.Operations {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		now := new.Operations[name]
		before, existed := old.Operations[name]
		if !existed {
			diff.NewOperations = append(diff.NewOperations, name)
			continue
		}
		diff.Widened = append(diff.Widened, widenings(name, before, now)...)
	}
	return diff
}

// widenings lists the ways one operation allows more now than it did before.
func widenings(name string, before, now Operation) []Change {
	if before.Authenticated && !now.Authenticated {
		return []Change{{Kind: SignInRemoved, Operation: name}}
	}
	switch {
	case before.Declared && !now.Declared:
		return []Change{{Kind: DeclarationRemoved, Operation: name}}
	case before.Declared && now.Declared:
		return allowedWidenings(name, before, now)
	}
	// Undeclared before and declared now is a gain in coverage, not a
	// widening: there was no stated intent to widen.
	return nil
}

// allowedWidenings lists what an operation's allowed list gained: "*", or
// personas by name.
func allowedWidenings(name string, before, now Operation) []Change {
	var out []Change
	added := minus(now.Allowed, before.Allowed)
	if contains(before.Allowed, Any) {
		added = nil // everyone was already allowed
	}
	var named []string
	for _, p := range added {
		if p == Any {
			out = append(out, Change{Kind: AnyAdded, Operation: name})
		} else {
			named = append(named, p)
		}
	}
	if len(named) > 0 && !contains(now.Allowed, Any) {
		out = append(out, Change{Kind: PersonaAdded, Operation: name, Personas: named})
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func minus(a, b []string) []string {
	var out []string
	for _, v := range a {
		if !contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}
