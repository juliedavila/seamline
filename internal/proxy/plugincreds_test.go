package proxy

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// headerRecorder remembers the credential headers of the last request.
type headerRecorder struct {
	mu   sync.Mutex
	seen http.Header
}

func (rec *headerRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec.mu.Lock()
	rec.seen = r.Header.Clone()
	rec.mu.Unlock()
}

func (rec *headerRecorder) got(name string) string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.seen.Get(name)
}

// Claim: a credential a plugin sends itself never reaches the target, in
// any of the headers that carry one, with or without a persona. A scope
// may let one named header through; the header a persona's session uses
// is dropped regardless.
func TestAPluginsOwnCredentialsAreDropped(t *testing.T) {
	rec := &headerRecorder{}
	up := httptest.NewServer(rec)
	t.Cleanup(up.Close)
	own := map[string]string{
		"Authorization": "Bearer plugin-own", "Cookie": "session=plugin-own",
		"X-Api-Key": "plugin-own", "Api-Key": "plugin-own", "X-Trace": "kept",
	}

	_, px := startProxyWith(t, Options{LookupEnv: sessions}, personaJob(hostOf(t, up.URL), nil))
	c := clientFor(t, px, "j1", "t1")
	do(t, c, "GET", up.URL+"/a", own)
	for _, h := range credentialHeaders {
		if v := rec.got(h); v != "" {
			t.Errorf("with no persona, the target saw the plugin's %s: %q", h, v)
		}
	}
	if rec.got("X-Trace") != "kept" {
		t.Error("an ordinary header was dropped")
	}
	withPersona := map[string]string{PersonaHeader: "customer_basic"}
	for k, v := range own {
		withPersona[k] = v
	}
	do(t, c, "GET", up.URL+"/a", withPersona)
	if rec.got("Authorization") != "Bearer secret-basic" || rec.got("Cookie") != "" || rec.got("X-Api-Key") != "" {
		t.Errorf("with a persona the target saw %v", rec.seen)
	}

	// A scope that lets cookies through, and tries to let the session header through.
	_, px = startProxyWith(t, Options{LookupEnv: sessions}, personaJob(hostOf(t, up.URL), func(p *Policy) {
		p.PassHeaders = []string{"cookie", "Authorization"}
	}))
	c = clientFor(t, px, "j1", "t1")
	do(t, c, "GET", up.URL+"/a", own)
	if rec.got("Cookie") != "session=plugin-own" {
		t.Errorf("a passed header was dropped: %q", rec.got("Cookie"))
	}
	if rec.got("Authorization") != "" || rec.got("X-Api-Key") != "" {
		t.Errorf("the session header or an unlisted one got through: %v", rec.seen)
	}
}
