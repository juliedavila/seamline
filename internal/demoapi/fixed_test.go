package demoapi

import (
	"net/http"
	"testing"
)

// Claim: the fixed app closes each of the four seeded flaws and still
// serves the callers it should.
func TestTheFixedAppClosesEachSeededFlaw(t *testing.T) {
	h := New().Fixed().Handler()
	for _, c := range []struct {
		why, method, path, token, body string
		want                           int
	}{
		{"another customer's order", "GET", "/orders/2", "demo-alice", "", http.StatusForbidden},
		{"a zero quantity", "POST", "/orders", "demo-alice", `{"item":"cable","quantity":0,"total_cents":100}`, http.StatusBadRequest},
		{"a missing quantity", "POST", "/orders", "demo-alice", `{"item":"cable","total_cents":100}`, http.StatusBadRequest},
		{"a customer listing users", "GET", "/admin/users", "demo-alice", "", http.StatusForbidden},
		{"the debug endpoint", "GET", "/debug/config", "", "", http.StatusNotFound},

		{"a customer's own order", "GET", "/orders/1", "demo-alice", "", http.StatusOK},
		{"an admin reading any order", "GET", "/orders/2", "demo-admin", "", http.StatusOK},
		{"an admin listing users", "GET", "/admin/users", "demo-admin", "", http.StatusOK},
		{"a good order", "POST", "/orders", "demo-alice", `{"item":"cable","quantity":2,"total_cents":100}`, http.StatusCreated},
	} {
		if rec := call(t, h, c.method, c.path, c.token, c.body); rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.why, rec.Code, c.want)
		}
	}
}

// Claim: the app is vulnerable unless it is told otherwise.
func TestTheAppIsVulnerableByDefault(t *testing.T) {
	h := New().Handler()
	if rec := call(t, h, "GET", "/orders/2", "demo-alice", ""); rec.Code != http.StatusOK {
		t.Errorf("another customer's order: status %d, want 200", rec.Code)
	}
	if rec := call(t, h, "GET", "/debug/config", "", ""); rec.Code != http.StatusOK {
		t.Errorf("the debug endpoint: status %d, want 200", rec.Code)
	}
}
