package pluginkit

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// Claim: each of the kit's own calls has a time limit a run can live with.
func TestTheKitsOwnCallsHaveTimeLimits(t *testing.T) {
	for name, limit := range map[string]time.Duration{"proxy CA": caFetchLimit, "service": serviceLimit, "proxy stats": statsLimit} {
		if limit < time.Second || limit > 5*time.Minute {
			t.Errorf("the %s call waits %s", name, limit)
		}
	}
}

// Claim: a proxy that accepts the request for its CA and never answers does
// not hold the plugin: the kit gives up and goes on without a CA.
func TestAProxyThatNeverAnswersForItsCADoesNotHoldThePlugin(t *testing.T) {
	hold := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hold }))
	t.Cleanup(silent.Close)
	t.Cleanup(func() { close(hold) })
	was := caFetchLimit
	caFetchLimit = 100 * time.Millisecond
	t.Cleanup(func() { caFetchLimit = was })
	u, err := url.Parse(silent.URL)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if pem := proxyCA(u); pem != nil {
		t.Fatalf("a proxy that never answered gave a CA: %q", pem)
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Fatalf("the kit waited %s for the proxy's CA", waited)
	}
}
