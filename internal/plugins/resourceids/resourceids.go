// Package resourceids reads resource identifiers out of an API's collection
// responses. Plugins use it to learn which objects each persona's own
// listing returns, which is the evidence for who an object belongs to.
package resourceids

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FromCollection pulls resource IDs out of a collection response: a JSON array
// of objects, or an object wrapping one under a common key.
func FromCollection(body []byte, param string) []string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		if obj, isObj := v.(map[string]any); isObj {
			for _, key := range []string{"items", "data", "results"} {
				if arr, isArr := obj[key].([]any); isArr {
					items = arr
					break
				}
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{param, "id"} {
			id := idString(obj[key])
			if id != "" && !seen[id] && !strings.ContainsAny(id, "/?#") {
				seen[id] = true
				out = append(out, id)
				break
			}
		}
	}
	return out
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
