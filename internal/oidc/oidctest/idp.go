// Package oidctest is a small in-process identity provider for tests. It
// behaves like one Keycloak realm as far as Seamline is concerned: metadata,
// a login form, the authorization code flow with PKCE, RS256 tokens and a
// published key set. It is for tests only.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"
)

// User is a test identity.
type User struct {
	Password string
	Roles    []string
}

// Server is one fake realm.
type Server struct {
	*httptest.Server
	ClientID    string
	RedirectURI string
	Users       map[string]User
	TokenTTL    time.Duration
	// TokenIssuer, when set, is written as the issuer of the tokens the
	// sign-in flow returns, in place of this server's own. It stands in for
	// an identity provider that hands back another issuer's token.
	TokenIssuer string

	key    *rsa.PrivateKey
	issuer string

	mu      sync.Mutex
	pending map[string]pendingAuth // by form session
	codes   map[string]grant       // by authorization code
	logins  int
}

type pendingAuth struct{ state, challenge, redirect string }
type grant struct{ user, challenge string }

// New starts a fake realm named realm.
func New(realm, clientID, redirectURI string, users map[string]User) *Server {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	s := &Server{ClientID: clientID, RedirectURI: redirectURI, Users: users, TokenTTL: 5 * time.Minute,
		key: key, pending: map[string]pendingAuth{}, codes: map[string]grant{}}
	base := "/realms/" + realm
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+base+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 s.URL + base,
			"authorization_endpoint": s.URL + base + "/protocol/openid-connect/auth",
			"token_endpoint":         s.URL + base + "/protocol/openid-connect/token",
			"jwks_uri":               s.URL + base + "/protocol/openid-connect/certs",
		})
	})
	mux.HandleFunc("GET "+base+"/protocol/openid-connect/certs", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "RSA", "kid": "enc-key", "use": "enc", "n": "AQAB", "e": "AQAB"},
			{"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
				"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())},
		}})
	})
	mux.HandleFunc("GET "+base+"/protocol/openid-connect/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != s.ClientID || q.Get("redirect_uri") != s.RedirectURI ||
			q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Error(w, "invalid authorization request", http.StatusBadRequest)
			return
		}
		session := random()
		s.mu.Lock()
		s.pending[session] = pendingAuth{q.Get("state"), q.Get("code_challenge"), q.Get("redirect_uri")}
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "AUTH_SESSION_ID", Value: session, Path: "/", HttpOnly: true})
		action := s.URL + base + "/login-actions/authenticate?session_code=" + session + "&execution=x&client_id=" + url.QueryEscape(s.ClientID)
		// The form mirrors Keycloak's: attributes in this order, action HTML-escaped.
		fmt.Fprintf(w, `<html><body><form id="kc-form-login" onsubmit="login.disabled = true; return true;" action="%s" method="post">`+
			`<input name="username"/><input name="password" type="password"/><input type="hidden" id="id-hidden-input" name="credentialId"/></form></body></html>`,
			html.EscapeString(action))
	})
	mux.HandleFunc("POST "+base+"/login-actions/authenticate", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("AUTH_SESSION_ID")
		session := r.URL.Query().Get("session_code")
		s.mu.Lock()
		p, ok := s.pending[session]
		s.mu.Unlock()
		if err != nil || !ok || cookie.Value != session {
			http.Error(w, "no login in progress", http.StatusBadRequest)
			return
		}
		user, known := s.Users[r.FormValue("username")]
		if !known || user.Password != r.FormValue("password") {
			w.WriteHeader(http.StatusOK) // Keycloak re-renders the form
			fmt.Fprint(w, `<html><body><span id="input-error">Invalid username or password.</span></body></html>`)
			return
		}
		code := random()
		s.mu.Lock()
		delete(s.pending, session)
		s.codes[code] = grant{r.FormValue("username"), p.challenge}
		s.logins++
		s.mu.Unlock()
		http.Redirect(w, r, p.redirect+"?state="+url.QueryEscape(p.state)+"&code="+code, http.StatusFound)
	})
	mux.HandleFunc("POST "+base+"/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		g, ok := s.codes[r.FormValue("code")]
		delete(s.codes, r.FormValue("code"))
		s.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !ok || r.FormValue("grant_type") != "authorization_code" || r.FormValue("client_id") != s.ClientID ||
			r.FormValue("redirect_uri") != s.RedirectURI || b64(sum[:]) != g.challenge {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": s.Mint(g.user, s.TokenTTL), "token_type": "Bearer", "expires_in": int(s.TokenTTL.Seconds()),
		})
	})
	s.Server = httptest.NewServer(mux)
	s.issuer = s.URL + base
	return s
}

// Issuer is the realm's issuer URL.
func (s *Server) Issuer() string { return s.issuer }

// Logins is how many times a user has signed in through the form.
func (s *Server) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// Mint signs an access token for a user, valid for ttl.
func (s *Server) Mint(username string, ttl time.Duration) string {
	now := time.Now()
	iss := s.issuer
	if s.TokenIssuer != "" {
		iss = s.TokenIssuer
	}
	head := b64([]byte(`{"alg":"RS256","typ":"JWT","kid":"test-key"}`))
	claims, _ := json.Marshal(map[string]any{
		"iss": iss, "sub": "user-" + username, "azp": s.ClientID,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix(),
		"preferred_username": username,
		"realm_access":       map[string]any{"roles": s.Users[username].Roles},
	})
	signed := head + "." + b64(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return signed + "." + b64(sig)
}

// MintClaims signs a token carrying the given claims, valid for ttl. The
// issuer, issue time and expiry are filled in. It lets a test realm stand in
// for an issuer with its own claims, such as a CI system's workload tokens.
func (s *Server) MintClaims(claims map[string]any, ttl time.Duration) string {
	now := time.Now()
	all := map[string]any{"iss": s.issuer, "iat": now.Unix(), "exp": now.Add(ttl).Unix()}
	for k, v := range claims {
		all[k] = v
	}
	head := b64([]byte(`{"alg":"RS256","typ":"JWT","kid":"test-key"}`))
	payload, _ := json.Marshal(all)
	signed := head + "." + b64(payload)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return signed + "." + b64(sig)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b64(b)
}
