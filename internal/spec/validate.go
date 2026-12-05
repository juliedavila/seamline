// Package spec validates documents against the Seamline schemas.
//
// It implements only the JSON Schema keywords the Seamline schemas use, with
// no dependencies. Supported lists them; a schema that uses anything else
// fails CheckSchema, so nothing is ever silently left unvalidated.
package spec

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"

	schemas "github.com/juliedavila/seamline/spec"
)

// Supported is the set of schema keywords Validate understands.
var Supported = map[string]bool{
	"$schema": true, "title": true, "description": true,
	"type": true, "required": true, "properties": true, "additionalProperties": true,
	"enum": true, "const": true, "items": true, "minItems": true,
	"minimum": true, "minLength": true, "maxLength": true, "pattern": true, "not": true,
}

// CheckSchema reports any keyword in schema that Validate does not support.
func CheckSchema(schema any) []string {
	var out []string
	checkKeywords(schema, "#", &out)
	sort.Strings(out)
	return out
}

// checkKeywords adds a message to out for each unsupported keyword in node
// and in the schemas nested in it.
func checkKeywords(node any, at string, out *[]string) {
	m, ok := node.(map[string]any)
	if !ok {
		return
	}
	for k, v := range m {
		if !Supported[k] {
			*out = append(*out, fmt.Sprintf("%s: unsupported keyword %q", at, k))
			continue
		}
		switch k {
		case "properties":
			checkPropertyKeywords(v, at, out)
		case "items", "not", "additionalProperties":
			checkKeywords(v, at+"/"+k, out)
		}
	}
}

// checkPropertyKeywords checks the schema of each property listed under a
// "properties" keyword.
func checkPropertyKeywords(v any, at string, out *[]string) {
	if props, ok := v.(map[string]any); ok {
		for name, sub := range props {
			checkKeywords(sub, at+"/properties/"+name, out)
		}
	}
}

// Validate returns one message per violation; an empty result means valid.
func Validate(schema, doc any) []string {
	var errs []string
	validate(schema, doc, "$", &errs)
	return errs
}

// fail records one violation at the given place in the document.
func fail(errs *[]string, at, format string, args ...any) {
	*errs = append(*errs, at+": "+fmt.Sprintf(format, args...))
}

func validate(schema, doc any, at string, errs *[]string) {
	s, ok := schema.(map[string]any)
	if !ok {
		return
	}

	if t, ok := s["type"].(string); ok && !hasType(doc, t) {
		fail(errs, at, "expected %s", t)
		return
	}
	validateValue(s, doc, at, errs)

	switch v := doc.(type) {
	case string:
		validateString(s, v, at, errs)
	case float64:
		if n, ok := s["minimum"].(float64); ok && v < n {
			fail(errs, at, "less than %v", n)
		}
	case []any:
		validateArray(s, v, at, errs)
	case map[string]any:
		validateRequired(s, v, at, errs)
		validateFields(s, v, at, errs)
	}
}

// validateValue checks the keywords that apply to a value of any type:
// const, enum and not.
func validateValue(s map[string]any, doc any, at string, errs *[]string) {
	if c, ok := s["const"]; ok && !reflect.DeepEqual(c, doc) {
		fail(errs, at, "must equal %v", c)
	}
	if enum, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if reflect.DeepEqual(e, doc) {
				found = true
				break
			}
		}
		if !found {
			fail(errs, at, "must be one of %v", enum)
		}
	}
	if not, ok := s["not"]; ok {
		var inner []string
		validate(not, doc, at, &inner)
		if len(inner) == 0 {
			fail(errs, at, "value is not allowed here")
		}
	}
}

// validateString checks a string's length and pattern.
func validateString(s map[string]any, v string, at string, errs *[]string) {
	if n, ok := s["minLength"].(float64); ok && float64(len([]rune(v))) < n {
		fail(errs, at, "shorter than %v characters", n)
	}
	if n, ok := s["maxLength"].(float64); ok && float64(len([]rune(v))) > n {
		fail(errs, at, "longer than %v characters", n)
	}
	if p, ok := s["pattern"].(string); ok {
		if re, err := regexp.Compile(p); err != nil {
			fail(errs, at, "schema pattern %q does not compile", p)
		} else if !re.MatchString(v) {
			fail(errs, at, "does not match %s", p)
		}
	}
}

// validateArray checks an array's length and each of its items.
func validateArray(s map[string]any, v []any, at string, errs *[]string) {
	if n, ok := s["minItems"].(float64); ok && float64(len(v)) < n {
		fail(errs, at, "fewer than %v items", n)
	}
	if items, ok := s["items"]; ok {
		for i, item := range v {
			validate(items, item, fmt.Sprintf("%s[%d]", at, i), errs)
		}
	}
}

// validateRequired checks an object has every field the schema requires.
func validateRequired(s, v map[string]any, at string, errs *[]string) {
	req, _ := s["required"].([]any)
	for _, r := range req {
		if name, _ := r.(string); name != "" {
			if _, present := v[name]; !present {
				fail(errs, at, "missing required field %q", name)
			}
		}
	}
}

// validateFields checks each field of an object against its property's
// schema, or against additionalProperties when the schema does not name it.
func validateFields(s, v map[string]any, at string, errs *[]string) {
	props, _ := s["properties"].(map[string]any)
	for name, value := range v {
		if sub, ok := props[name]; ok {
			validate(sub, value, at+"."+name, errs)
			continue
		}
		switch ap := s["additionalProperties"].(type) {
		case bool:
			if !ap {
				fail(errs, at, "unknown field %q", name)
			}
		case map[string]any:
			validate(ap, value, at+"."+name, errs)
		}
	}
}

func hasType(doc any, t string) bool {
	switch t {
	case "object":
		_, ok := doc.(map[string]any)
		return ok
	case "array":
		_, ok := doc.([]any)
		return ok
	case "string":
		_, ok := doc.(string)
		return ok
	case "boolean":
		_, ok := doc.(bool)
		return ok
	case "number":
		_, ok := doc.(float64)
		return ok
	case "integer":
		f, ok := doc.(float64)
		return ok && f == math.Trunc(f)
	case "null":
		return doc == nil
	}
	return false
}

// ValidateNamedAsReader is ValidateNamed for whoever reads a document a
// newer writer may have produced: fields the schema does not know are
// ignored, and everything else is checked. Writers use ValidateNamed, so
// that what they write is exactly what the schema allows.
func ValidateNamedAsReader(name string, doc any) ([]string, error) {
	problems, err := ValidateNamed(name, doc)
	var kept []string
	for _, p := range problems {
		if !strings.Contains(p, ": unknown field ") {
			kept = append(kept, p)
		}
	}
	return kept, err
}

// ValidateNamed validates doc against one of the embedded Seamline schemas:
// "job", "plugin", "finding", "environment" or "run".
func ValidateNamed(name string, doc any) ([]string, error) {
	raw, err := schemas.FS.ReadFile(name + ".schema.json")
	if err != nil {
		return nil, fmt.Errorf("unknown schema %q", name)
	}
	var schema any
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, fmt.Errorf("schema %q: %w", name, err)
	}
	return Validate(schema, doc), nil
}
