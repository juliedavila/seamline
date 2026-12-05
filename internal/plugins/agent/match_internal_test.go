package agent

import (
	"testing"

	"github.com/juliedavila/seamline/internal/intent"
)

// Claim: a request that fits two equally literal templates is judged against
// the same operation every time, and a more literal template still wins.
func TestARequestFittingTwoTemplatesIsAlwaysJudgedAgainstTheSameOne(t *testing.T) {
	r := &runner{doc: intent.Document{Operations: map[string]intent.Operation{
		"GET /orders/{id}":     {},
		"GET /{tenant}/export": {},
		"GET /orders/export":   {},
		"GET /a/{x}/c":         {},
		"GET /{y}/b/c":         {},
	}}}
	for i := 0; i < 200; i++ {
		if name, _, _, ok := r.matchOperation("GET", "/a/b/c"); !ok || name != "GET /a/{x}/c" {
			t.Fatalf("run %d: /a/b/c was judged against %q", i, name)
		}
		if name, _, _, ok := r.matchOperation("GET", "/orders/export"); !ok || name != "GET /orders/export" {
			t.Fatalf("run %d: /orders/export was judged against %q", i, name)
		}
	}
}
