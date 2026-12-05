package broker_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/juliedavila/seamline/internal/broker"
	"github.com/juliedavila/seamline/internal/oidc/oidctest"
)

// elsewhere is a server on another origin than the identity provider. It
// keeps what it was sent, so a test can show nothing reached it.
type elsewhere struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
}

func newElsewhere(t *testing.T) *elsewhere {
	t.Helper()
	e := &elsewhere{}
	e.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.bodies = append(e.bodies, r.Method+" "+r.URL.String()+" "+string(body))
		e.mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(e.Close)
	return e
}

// received is every request the server got: method, address and body.
func (e *elsewhere) received() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.bodies...)
}

// tamper lets a test change what the realm answers: change is given each
// answer after the realm has written it and before it is sent.
func tamper(idp *oidctest.Server, change func(r *http.Request, answer *httptest.ResponseRecorder)) {
	realm := idp.Config.Handler
	idp.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := httptest.NewRecorder()
		realm.ServeHTTP(answer, r)
		change(r, answer)
		for k, v := range answer.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(answer.Code)
		_, _ = w.Write(answer.Body.Bytes())
	})
}

// replaceBody swaps one piece of text for another in an answer's body.
func replaceBody(answer *httptest.ResponseRecorder, old, new string) {
	body := strings.ReplaceAll(answer.Body.String(), old, new)
	answer.Body.Reset()
	answer.Body.WriteString(body)
	answer.Header().Del("Content-Length")
}

var adminSession = broker.Request{JobID: "j1", App: "orders-api", Env: "staging", Persona: "admin"}

// Claim: issuer metadata that points the authorization or the token
// endpoint at another origin is refused, and the broker sends nothing there.
func TestIssuerMetadataThatPointsAtAnotherOriginIsRefused(t *testing.T) {
	for _, endpoint := range []string{"/protocol/openid-connect/auth", "/protocol/openid-connect/token"} {
		idp, other := realm(t, "nonprod"), newElsewhere(t)
		tamper(idp, func(r *http.Request, answer *httptest.ResponseRecorder) {
			if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
				replaceBody(answer, idp.Issuer()+endpoint, other.URL+endpoint)
			}
		})
		s, err := newBroker(t, config(idp), nil).SessionFor(context.Background(), adminSession)
		if err == nil || s.AccessToken != "" || !strings.Contains(err.Error(), "issuer metadata points at another origin") {
			t.Errorf("%s on another origin: session %+v, err %v", endpoint, s, err)
		}
		if got := other.received(); len(got) != 0 {
			t.Errorf("%s on another origin: the broker sent it %d requests: %q", endpoint, len(got), got)
		}
	}
}

// Claim: a login form that posts to another origin is refused, and the
// password is never sent there.
func TestALoginFormThatPostsToAnotherOriginIsRefused(t *testing.T) {
	idp, other := realm(t, "nonprod"), newElsewhere(t)
	tamper(idp, func(r *http.Request, answer *httptest.ResponseRecorder) {
		if strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/auth") {
			replaceBody(answer, idp.Issuer()+"/login-actions/authenticate", other.URL+"/login-actions/authenticate")
		}
	})
	s, err := newBroker(t, config(idp), nil).SessionFor(context.Background(), adminSession)
	if err == nil || s.AccessToken != "" || !strings.Contains(err.Error(), "login form posts to another origin") {
		t.Errorf("session %+v, err %v", s, err)
	}
	got := other.received()
	if len(got) != 0 {
		t.Errorf("the broker sent the other origin %d requests", len(got))
	}
	if strings.Contains(strings.Join(got, "\n"), "pw-admin") {
		t.Error("the password was sent to the other origin")
	}
	if idp.Logins() != 0 {
		t.Errorf("expected no login, got %d", idp.Logins())
	}
}

// changeRedirect rewrites the address the realm redirects to after a
// sign-in.
func changeRedirect(idp *oidctest.Server, change func(*url.URL)) {
	tamper(idp, func(r *http.Request, answer *httptest.ResponseRecorder) {
		location := answer.Header().Get("Location")
		if location == "" {
			return
		}
		u, err := url.Parse(location)
		if err != nil {
			panic(err)
		}
		change(u)
		answer.Header().Set("Location", u.String())
	})
}

// Claim: a sign-in redirect that carries the wrong state is refused, even
// when it carries a code the identity provider would honour.
func TestASignInRedirectWithTheWrongStateIsRefused(t *testing.T) {
	idp := realm(t, "nonprod")
	changeRedirect(idp, func(u *url.URL) {
		q := u.Query()
		q.Set("state", "someone-elses-state")
		u.RawQuery = q.Encode()
	})
	s, err := newBroker(t, config(idp), nil).SessionFor(context.Background(), adminSession)
	if err == nil || s.AccessToken != "" || !strings.Contains(err.Error(), "wrong state") {
		t.Fatalf("session %+v, err %v", s, err)
	}
}

// Claim: a sign-in that redirects somewhere other than the app's redirect
// URI is refused, even when the state and the code are right.
func TestASignInThatRedirectsAwayFromTheRedirectURIIsRefused(t *testing.T) {
	idp := realm(t, "nonprod")
	changeRedirect(idp, func(u *url.URL) { u.Host = "elsewhere.example.test" })
	s, err := newBroker(t, config(idp), nil).SessionFor(context.Background(), adminSession)
	if err == nil || s.AccessToken != "" || !strings.Contains(err.Error(), "sign-in did not complete") {
		t.Fatalf("session %+v, err %v", s, err)
	}
}
