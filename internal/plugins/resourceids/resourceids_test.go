package resourceids

import (
	"strings"
	"testing"
)

func TestFromCollection(t *testing.T) {
	cases := []struct{ name, body, param, want string }{
		{"a bare array", `[{"id":1},{"id":2}]`, "id", "1,2"},
		{"the parameter's own name wins over id", `[{"id":"x","groupId":"g1"}]`, "groupId", "g1"},
		{"wrapped under a common key", `{"items":[{"id":"a"}]}`, "id", "a"},
		{"wrapped under the resource's own name, beside a count", `{"count":2,"groups":[{"groupId":"g1"},{"groupId":"g2"}]}`, "groupId", "g1,g2"},
		{"two arrays of objects: no telling which is the listing", `{"groups":[{"id":"a"}],"errors":[{"id":"b"}]}`, "id", ""},
		{"an ID that would change the path is dropped", `[{"id":"a/b"},{"id":"ok"}]`, "id", "ok"},
		{"not JSON", `<html>`, "id", ""},
		{"dot segments would walk the path", `[{"id":".."},{"id":"."},{"id":"ok"}]`, "id", "ok"},
		{"a backslash or a control character", "[{\"id\":\"a\\\\b\"},{\"id\":\"a\\u0000b\"},{\"id\":\"fine\"}]", "id", "fine"},
	}
	for _, c := range cases {
		if got := strings.Join(FromCollection([]byte(c.body), c.param), ","); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
