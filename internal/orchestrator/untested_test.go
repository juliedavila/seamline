package orchestrator

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Claim: a plugin counts as having tested nothing only when it finished and
// its summary says so: operations_tested is an empty list, null, or zero.
// A plugin that does not report the field, or did not finish, is left out.
func TestWhichPluginsTestedNothing(t *testing.T) {
	result := func(name, status, summary string) PluginResult {
		return PluginResult{Plugin: name, Status: status, Summary: json.RawMessage(summary)}
	}
	got := untested([]PluginResult{
		result("empty-list", StatusComplete, `{"operations_tested":[]}`),
		result("null-list", StatusComplete, `{"operations_tested":null}`),
		result("zero", StatusComplete, `{"operations_tested":0}`),
		result("some", StatusComplete, `{"operations_tested":["GET /a"]}`),
		result("three", StatusComplete, `{"operations_tested":3}`),
		result("no-field", StatusComplete, `{"operations":12}`),
		result("failed", StatusError, `{"operations_tested":[]}`),
		result("no-summary", StatusComplete, ``),
		result("not-json", StatusComplete, `nope`),
	})
	if want := []string{"empty-list", "null-list", "zero"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
