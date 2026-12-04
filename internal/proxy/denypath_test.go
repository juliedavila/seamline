package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Claim: a deny rule cannot be stepped around with a spelling the app
// would route to the same handler.
func TestDenyRulesCoverAlternateSpellings(t *testing.T) {
	deny := []string{"/logout", "/admin/reset"}
	for _, p := range []string{
		"/logout", "/logout/", "/LOGOUT", "//logout", "/./logout", "/a/../logout", "/logout/now",
		"/logout;jsessionid=1", "/logout;", "/logout;a=1/now", "/x;y/../logout", "/;x/logout",
		`/logout\x`, `\logout`, "/logout.json", "/Logout.HTML", "/logout.json;v=1",
		"/admin/reset;x", "/admin;x/reset", "/admin/reset.do",
	} {
		if !pathDenied(deny, p) {
			t.Errorf("%q is not denied", p)
		}
	}
	for _, p := range []string{"/logout2", "/log", "/logouts/now", "/admin", "/admin/resets", "/v1.2/logout2", "/orders/logout", "/.logout"} {
		if pathDenied(deny, p) {
			t.Errorf("%q is denied, and should not be", p)
		}
	}
}

// The same, through the proxy: an encoded semicolon reaches the matcher decoded.
func TestADeniedPathIsRefusedHoweverItIsSpelled(t *testing.T) {
	reached := false
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer up.Close()
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("tok"), AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true,
		DenyPaths: []string{"/logout"}})
	c := clientFor(t, px, "j1", "tok")
	for _, p := range []string{"/logout;jsessionid=1", "/logout%3Bx", "/logout.json", "/logout%5Cx"} {
		resp, _ := do(t, c, "GET", up.URL+p, nil)
		wantBlocked(t, resp, 403, ReasonPathDenied)
	}
	if reached {
		t.Fatal("a denied path reached the app")
	}
}
