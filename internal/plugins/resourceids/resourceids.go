// Package resourceids reads resource identifiers out of an API's collection
// responses. Plugins use it to learn which objects each persona's own
// listing returns, which is the evidence for who an object belongs to.
package resourceids

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Field returns a string field of the listed item whose ID is id, or of the
// body itself when it is one object and not a listing. It is how a plugin
// reads who a resource belongs to.
func Field(body []byte, param, id, field string) string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	items, _ := v.([]any)
	if obj, isObj := v.(map[string]any); isObj {
		var ok bool
		if items, ok = listing(obj); !ok {
			return idString(obj[field])
		}
	}
	for _, item := range items {
		obj, isObj := item.(map[string]any)
		if !isObj {
			continue
		}
		if got := itemID(obj, param); got != "" && got == id {
			return idString(obj[field])
		}
	}
	return ""
}

// listing returns the array a wrapper object holds: the one under "items",
// "data" or "results", or else its only array of objects.
func listing(obj map[string]any) ([]any, bool) {
	for _, key := range []string{"items", "data", "results"} {
		if arr, isArr := obj[key].([]any); isArr {
			return arr, true
		}
	}
	if items := onlyObjectArray(obj); items != nil {
		return items, true
	}
	return nil, false
}

// itemID returns an item's ID: its param field, or its "id" field when that
// one is empty.
func itemID(obj map[string]any, param string) string {
	for _, key := range []string{param, "id"} {
		if got := idString(obj[key]); got != "" {
			return got
		}
	}
	return ""
}

// FromCollection pulls resource IDs out of a collection response: a JSON array
// of objects, or an object wrapping one. The wrapper's key is "items",
// "data" or "results", or else the only field that holds an array of
// objects, as in {"count": 2, "groups": [...]}.
func FromCollection(body []byte, param string) []string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		if obj, isObj := v.(map[string]any); isObj {
			items, _ = listing(obj)
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if id := newID(obj, param, seen); id != "" {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// newID returns the first of an item's param and "id" fields that holds a
// usable ID not seen before, or "".
func newID(obj map[string]any, param string, seen map[string]bool) string {
	for _, key := range []string{param, "id"} {
		id := idString(obj[key])
		if usable(id) && !seen[id] {
			return id
		}
	}
	return ""
}

// onlyObjectArray returns the one field of obj that is an array of objects.
// With two or more there is no telling which is the listing, so none is used.
func onlyObjectArray(obj map[string]any) []any {
	var found []any
	n := 0
	for _, v := range obj {
		arr, ok := v.([]any)
		if !ok || len(arr) == 0 {
			continue
		}
		if _, isObj := arr[0].(map[string]any); isObj {
			found = arr
			n++
		}
	}
	if n != 1 {
		return nil
	}
	return found
}

// usable says whether an ID can stand as exactly one path segment. IDs come
// from the app under test, so one that would change the path it is put in
// ("..", or anything with a separator or a control character) is dropped.
func usable(id string) bool {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/?#\\") {
		return false
	}
	for _, c := range id {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func idString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
	}
	return ""
}
