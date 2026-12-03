package sink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Claim: a webhook that redirects has not received the event. Following
// the redirect can drop the body and its signature, and a 2xx from
// wherever it led would then be counted as delivery.
func TestAWebhookRedirectIsNotADelivery(t *testing.T) {
	landed := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { landed++ }))
	defer elsewhere.Close()
	for _, code := range []int{http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL, code)
		}))
		out := Deliver(context.Background(), []Config{{Kind: "webhook", URL: hook.URL, SecretEnv: "HOOK_SECRET"}}, testRun(t),
			Options{LookupEnv: env, Backoff: time.Millisecond})
		hook.Close()
		if out[0].OK {
			t.Errorf("a %d redirect counted as delivered", code)
		}
	}
	if landed != 0 {
		t.Errorf("the event was sent on to the redirect target %d time(s)", landed)
	}
}
