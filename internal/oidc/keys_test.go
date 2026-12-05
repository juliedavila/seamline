package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// testKeys are two signing keys, made once for the whole package.
var testKeys = sync.OnceValue(func() [2]*rsa.PrivateKey {
	var keys [2]*rsa.PrivateKey
	for i := range keys {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		keys[i] = k
	}
	return keys
})

// issuer is a fake identity provider whose published keys a test can change.
type issuer struct {
	*httptest.Server

	mu      sync.Mutex
	keys    []map[string]string
	down    bool
	named   string // the issuer the metadata names; empty means its own URL
	fetches int    // how many times the key set was served
}

func newIssuer(t *testing.T, keys ...map[string]string) *issuer {
	t.Helper()
	s := &issuer{keys: keys}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		named := s.named
		if named == "" {
			named = s.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": named, "jwks_uri": s.URL + "/keys"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.fetches++
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": s.keys})
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// publish replaces the key set the issuer serves.
func (s *issuer) publish(keys ...map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = keys
}

func (s *issuer) setDown(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = down
}

func (s *issuer) fetched() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetches
}

// token signs a token from this issuer, valid for a minute.
func (s *issuer) token(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid})
	claims, _ := json.Marshal(map[string]any{"iss": s.URL, "exp": time.Now().Add(time.Minute).Unix()})
	signed := b64(head) + "." + b64(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + b64(sig)
}

// jwk is the published form of a key. An empty use leaves the field out.
func jwk(key *rsa.PrivateKey, kid, kty, use string) map[string]string {
	b64 := base64.RawURLEncoding.EncodeToString
	out := map[string]string{"kty": kty, "kid": kid,
		"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}
	if use != "" {
		out["use"] = use
	}
	return out
}

// fetchedAgo sets how long ago the verifier last fetched its keys.
func fetchedAgo(v *Verifier, d time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.fetched = time.Now().Add(-d)
}

func wantErr(t *testing.T, what string, err error, mention string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), mention) {
		t.Fatalf("%s: err %v, want one that mentions %q", what, err, mention)
	}
}

func TestTheDefaultClientGivesUpAfterTenSeconds(t *testing.T) {
	if got := (&Verifier{}).client().Timeout; got != 10*time.Second {
		t.Fatalf("default client timeout is %v, want 10s", got)
	}
	own := &http.Client{Timeout: time.Second}
	if (&Verifier{HTTP: own}).client() != own {
		t.Fatal("the verifier did not use the client it was given")
	}
}

func TestTheKeySetIsFetchedOnceWhileItIsFresh(t *testing.T) {
	a := testKeys()[0]
	idp := newIssuer(t, jwk(a, "a", "RSA", "sig"))
	v := &Verifier{Issuer: idp.URL}
	for range 3 {
		if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
			t.Fatal(err)
		}
	}
	fetchedAgo(v, 59*time.Minute)
	if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
		t.Fatal(err)
	}
	if n := idp.fetched(); n != 1 {
		t.Fatalf("the key set was fetched %d times, want 1", n)
	}
}

func TestAWithdrawnKeyStopsBeingAcceptedAfterAnHour(t *testing.T) {
	a, b := testKeys()[0], testKeys()[1]
	idp := newIssuer(t, jwk(a, "a", "RSA", "sig"))
	v := &Verifier{Issuer: idp.URL}
	if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
		t.Fatal(err)
	}
	idp.publish(jwk(b, "b", "RSA", "sig"))

	fetchedAgo(v, 59*time.Minute)
	if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
		t.Fatalf("59 minutes after the fetch: %v", err)
	}
	fetchedAgo(v, 61*time.Minute)
	_, err := v.Verify(idp.token(t, a, "a"))
	wantErr(t, "61 minutes after the fetch", err, "does not publish")
	if _, err := v.Verify(idp.token(t, b, "b")); err != nil {
		t.Fatalf("the issuer's new key: %v", err)
	}
	if n := idp.fetched(); n != 2 {
		t.Fatalf("the key set was fetched %d times, want 2", n)
	}
}

func TestAnIssuerThatCannotBeReachedIsToleratedForADay(t *testing.T) {
	a := testKeys()[0]
	idp := newIssuer(t, jwk(a, "a", "RSA", "sig"))
	v := &Verifier{Issuer: idp.URL}
	if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
		t.Fatal(err)
	}
	idp.setDown(true)

	fetchedAgo(v, 23*time.Hour)
	if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
		t.Fatalf("23 hours after the fetch: %v", err)
	}
	fetchedAgo(v, 25*time.Hour)
	_, err := v.Verify(idp.token(t, a, "a"))
	wantErr(t, "25 hours after the fetch", err, "fetch issuer keys")
	_, err = v.Verify(idp.token(t, a, "a"))
	wantErr(t, "after the old keys were dropped", err, "fetch issuer keys")

	idp.setDown(false)
	if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
		t.Fatalf("once the issuer is back: %v", err)
	}
}

func TestAnUnknownKeyIsNotLookedUpAgainWithinTenSeconds(t *testing.T) {
	a, b := testKeys()[0], testKeys()[1]
	idp := newIssuer(t, jwk(a, "a", "RSA", "sig"))
	v := &Verifier{Issuer: idp.URL}
	if _, err := v.Verify(idp.token(t, a, "a")); err != nil {
		t.Fatal(err)
	}
	idp.publish(jwk(a, "a", "RSA", "sig"), jwk(b, "b", "RSA", "sig"))

	fetchedAgo(v, 9*time.Second)
	_, err := v.Verify(idp.token(t, b, "b"))
	wantErr(t, "9 seconds after the fetch", err, "does not publish")
	if n := idp.fetched(); n != 1 {
		t.Fatalf("the key set was fetched %d times, want 1", n)
	}
	fetchedAgo(v, 11*time.Second)
	if _, err := v.Verify(idp.token(t, b, "b")); err != nil {
		t.Fatalf("11 seconds after the fetch: %v", err)
	}
	if n := idp.fetched(); n != 2 {
		t.Fatalf("the key set was fetched %d times, want 2", n)
	}
}

func TestMetadataThatNamesAnotherIssuerIsRefused(t *testing.T) {
	a := testKeys()[0]
	idp := newIssuer(t, jwk(a, "a", "RSA", "sig"))
	idp.named = "https://elsewhere.example.test"
	_, err := Discover(context.Background(), idp.Client(), idp.URL)
	wantErr(t, "discover", err, "names issuer")
	_, err = (&Verifier{Issuer: idp.URL}).Verify(idp.token(t, a, "a"))
	wantErr(t, "verify", err, "fetch issuer keys")
	if n := idp.fetched(); n != 0 {
		t.Fatalf("the key set was fetched %d times, want 0", n)
	}
}

func TestOnlyRSASigningKeysAreUsed(t *testing.T) {
	a, b := testKeys()[0], testKeys()[1]
	idp := newIssuer(t,
		jwk(a, "encryption", "RSA", "enc"),
		jwk(a, "other-type", "EC", "sig"),
		jwk(b, "no-use", "RSA", ""),
		jwk(b, "signing", "RSA", "sig"),
	)
	keys, err := FetchKeys(context.Background(), idp.Client(), idp.URL)
	if err != nil {
		t.Fatal(err)
	}
	for kid, want := range map[string]bool{"encryption": false, "other-type": false, "no-use": true, "signing": true} {
		if _, got := keys[kid]; got != want {
			t.Errorf("key %q used: %v, want %v", kid, got, want)
		}
	}
	v := &Verifier{Issuer: idp.URL}
	if _, err := v.Verify(idp.token(t, b, "no-use")); err != nil {
		t.Fatalf("a token signed with a key that names no use: %v", err)
	}
	_, err = v.Verify(idp.token(t, a, "encryption"))
	wantErr(t, "a token signed with an encryption key", err, "does not publish")
}

// Claim: a key set that answers with an error status is reported with that
// status, even when its body would parse.
func TestAKeySetThatAnswersWithAnErrorStatusIsRefused(t *testing.T) {
	var s *httptest.Server
	s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/openid-configuration") {
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, s.URL, s.URL+"/keys")
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(s.Close)
	_, err := FetchKeys(context.Background(), s.Client(), s.URL)
	wantErr(t, "fetch keys", err, "key set returned status 503")
}
