package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Claim: while one persona's session is being fetched from a slow broker,
// requests for another persona are not held up; and requests for the same
// persona wait for one fetch and do not each start their own.
func TestASlowSignInForOnePersonaDoesNotHoldTheOthers(t *testing.T) {
	idp := testRealm(t, "nonprod")
	release, adminAsked := make(chan struct{}), make(chan struct{}, 8)
	var fetches atomic.Int64
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		user := "alice"
		if req["persona"] == "admin" {
			user = "admin"
			fetches.Add(1)
			adminAsked <- struct{}{}
			<-release
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": idp.Mint(user, 5*time.Minute)})
	}))
	t.Cleanup(broker.Close)
	up := httptest.NewServer(&recorder{})
	t.Cleanup(up.Close)
	_, px := startBrokered(t, brokerConfig(hostOf(t, up.URL), broker.URL, idp.Issuer()))
	c := clientFor(t, px, "j1", "t1")
	get := func(persona string) int {
		resp, _ := do(t, c, "GET", up.URL+"/a", map[string]string{PersonaHeader: persona})
		return resp.StatusCode
	}

	var admins sync.WaitGroup
	for i := 0; i < 3; i++ {
		admins.Add(1)
		go func() { defer admins.Done(); get("admin") }()
	}
	select {
	case <-adminAsked: // the broker is now holding the admin sign-in
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the broker was never asked to sign the admin in")
	}
	done := make(chan int, 1)
	go func() { done <- get("customer_basic") }()
	select {
	case status := <-done:
		if status != 200 {
			t.Errorf("the other persona got %d", status)
		}
	case <-time.After(10 * time.Second):
		t.Error("the other persona waited behind the slow sign-in")
	}
	close(release)
	admins.Wait()
	if n := fetches.Load(); n != 1 {
		t.Errorf("three requests for one persona made %d fetches", n)
	}
}

// Claim: a fixed job needs a request limit, like every other job.
func TestAFixedJobNeedsARequestLimit(t *testing.T) {
	job := Policy{JobID: "j", TokenSHA256: hashToken("t"), AllowedHosts: []string{"app.example.test:443"}}
	if err := (Config{Jobs: []Policy{job}}).Validate(); err == nil {
		t.Error("a job with no max_requests was accepted")
	}
	job.MaxRequests = 10
	if err := (Config{Jobs: []Policy{job}}).Validate(); err != nil {
		t.Errorf("a job with a limit was refused: %v", err)
	}
}
