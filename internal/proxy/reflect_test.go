package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// Claim: a persona's session stays in the proxy even when the app under
// test echoes request headers back.
func TestASessionEchoedInAResponseHeaderDoesNotReachThePlugin(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("X-Debug-Auth", auth)                                    // the whole header
		w.Header().Set("X-Trace", "token="+strings.TrimPrefix(auth, "Bearer ")) // the token alone, inside other text
		w.Header().Set("Location", "/next?session="+url.QueryEscape(auth))      // URL-escaped
		w.Header().Add("X-Multi", "harmless")
		w.Header().Add("X-Multi", auth)
		w.Header().Set("X-Request-Id", "req-1234567890")
	}))
	defer up.Close()
	t.Setenv("ADMIN_SESSION", "s3cr3t-session-value")
	px := startProxy(t, Policy{JobID: "j1", MaxRequests: 1000000, TokenSHA256: hashToken("tok"), AllowedHosts: []string{hostOf(t, up.URL)}, AllowLoopback: true,
		Personas: map[string]Persona{"admin": {Header: "Authorization", Prefix: "Bearer ", ValueEnv: "ADMIN_SESSION"}}})
	resp, _ := do(t, clientFor(t, px, "j1", "tok"), "GET", up.URL+"/x", map[string]string{PersonaHeader: "admin"})
	for name, values := range resp.Header {
		for _, v := range values {
			if strings.Contains(v, "s3cr3t-session-value") {
				t.Errorf("the plugin received the session in %s: %q", name, v)
			}
		}
	}
	if resp.Header.Get("X-Request-Id") != "req-1234567890" {
		t.Error("a header that carried no session was dropped")
	}
}

func TestDropHeadersCarrying(t *testing.T) {
	h := http.Header{
		"X-Echo":    {"Bearer abcdefgh12345678"},
		"X-Escaped": {"v=Bearer+abcdefgh12345678"},
		"X-Bare":    {"abcdefgh12345678"},
		"X-Short":   {"ab"},
		"X-Other":   {"nothing to see"},
	}
	// A secret too short to search for safely is ignored, not matched everywhere.
	got := dropHeadersCarrying(h, "Bearer abcdefgh12345678", "abcdefgh12345678", "ab", "")
	sort.Strings(got)
	if strings.Join(got, ",") != "X-Bare,X-Echo,X-Escaped" || len(h) != 2 {
		t.Fatalf("dropped %v, left %v", got, h)
	}
}
