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
	"fmt"
	"sort"
	"strings"
)

// Extensions that carry intent.
const (
	AllowedPersonas    = "x-seamline-allowed-personas"
	PrivilegedPersonas = "x-seamline-privileged-personas"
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
	d.Privileged = stringList(doc[PrivilegedPersonas])
	paths, _ := doc["paths"].(map[string]any)
	for path, item := range paths {
		byMethod, _ := item.(map[string]any)
		for _, m := range methods {
			op, ok := byMethod[m].(map[string]any)
			if !ok {
				continue
			}
			o := Operation{Authenticated: requiresAuth(doc, op)}
			if v, declared := op[AllowedPersonas]; declared {
				o.Declared, o.Allowed = true, stringList(v)
			}
			d.Operations[strings.ToUpper(m)+" "+path] = o
		}
	}
	return d, nil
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

func stringList(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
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
		if before.Authenticated && !now.Authenticated {
			diff.Widened = append(diff.Widened, Change{Kind: SignInRemoved, Operation: name})
			continue
		}
		switch {
		case before.Declared && !now.Declared:
			diff.Widened = append(diff.Widened, Change{Kind: DeclarationRemoved, Operation: name})
		case before.Declared && now.Declared:
			added := minus(now.Allowed, before.Allowed)
			if contains(before.Allowed, Any) {
				added = nil // everyone was already allowed
			}
			var named []string
			for _, p := range added {
				if p == Any {
					diff.Widened = append(diff.Widened, Change{Kind: AnyAdded, Operation: name})
				} else {
					named = append(named, p)
				}
			}
			if len(named) > 0 && !contains(now.Allowed, Any) {
				diff.Widened = append(diff.Widened, Change{Kind: PersonaAdded, Operation: name, Personas: named})
			}
		}
		// Undeclared before and declared now is a gain in coverage, not a
		// widening: there was no stated intent to widen.
	}
	return diff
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
