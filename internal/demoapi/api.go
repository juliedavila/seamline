// Package demoapi is a deliberately vulnerable orders API used to prove the
// harness works. NEVER deploy it anywhere real. Its seeded flaws are listed
// in demo/FLAWS.md and each one is marked in this file with its ID.
package demoapi

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/juliedavila/seamline/internal/oidc"
)

//go:embed openapi.json
var openAPI []byte

// OpenAPI returns the demo API's OpenAPI document, as it is kept in the
// repository.
func OpenAPI() []byte { return append([]byte(nil), openAPI...) }

// Order is one order in the demo store.
type Order struct {
	ID         int    `json:"id"`
	Owner      string `json:"owner"`
	Item       string `json:"item"`
	Quantity   int    `json:"quantity"`
	TotalCents int    `json:"total_cents"`
	UnitCents  int    `json:"unit_cents"`
}

type user struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

// Demo bearer tokens, used when the API is built with New. An API built with
// NewWithIssuer ignores them and accepts only tokens from its identity realm.
var demoTokens = map[string]user{
	"demo-alice": {Name: "alice", Role: "customer"},
	"demo-bob":   {Name: "bob", Role: "customer"},
	"demo-admin": {Name: "admin", Role: "admin"},
}

// API is the in-memory demo service.
type API struct {
	mu       sync.Mutex
	orders   map[int]Order
	next     int
	verifier *oidc.Verifier // nil means the static demo tokens
	fixed    bool           // the four seeded flaws are closed
}

// Fixed closes the four seeded flaws, so a scan of the same app can be
// shown to pass. It returns the API it was called on.
func (a *API) Fixed() *API {
	a.fixed = true
	return a
}

// NewWithIssuer returns an API that accepts only access tokens signed by
// one identity realm and issued to one client, the way a real service is
// tied to its own realm. A token from any other realm is refused.
func NewWithIssuer(issuer, clientID string) *API {
	a := New()
	a.verifier = &oidc.Verifier{Issuer: issuer, ClientID: clientID}
	return a
}

// New returns an API seeded with one order each for alice and bob.
func New() *API {
	return &API{
		orders: map[int]Order{
			1: {ID: 1, Owner: "alice", Item: "keyboard", Quantity: 1, TotalCents: 8900, UnitCents: 8900},
			2: {ID: 2, Owner: "bob", Item: "monitor", Quantity: 2, TotalCents: 39800, UnitCents: 19900},
		},
		next: 3,
	}
}

// Handler returns the HTTP handler for the API.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		// Says whether the caller sent a credential, and never what it was.
		// The smoke test uses it to prove the proxy drops a plugin's own.
		w.Header().Set(CredentialPresented, strconv.FormatBool(r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != ""))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAPI)
	})
	mux.HandleFunc("GET /whoami", a.auth(func(w http.ResponseWriter, _ *http.Request, u user) {
		writeJSON(w, http.StatusOK, u)
	}))
	mux.HandleFunc("GET /orders", a.auth(a.listOrders))
	mux.HandleFunc("POST /orders", a.auth(a.createOrder))
	mux.HandleFunc("GET /orders/{id}", a.auth(a.getOrder))
	mux.HandleFunc("GET /admin/users", a.auth(a.listUsers))
	mux.HandleFunc("GET /debug/config", a.debugConfig)
	return recoverer(mux)
}

func (a *API) listOrders(w http.ResponseWriter, _ *http.Request, u user) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []Order{}
	for _, o := range a.orders {
		if o.Owner == u.Name {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getOrder(w http.ResponseWriter, r *http.Request, u user) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "order id must be a number")
		return
	}
	a.mu.Lock()
	o, ok := a.orders[id]
	a.mu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "no such order")
		return
	}
	// SEAM-DEMO-1: broken object-level authorization. The handler never
	// checks that the order belongs to the caller, unless the API is fixed.
	if a.fixed && o.Owner != u.Name && u.Role != "admin" {
		writeError(w, http.StatusForbidden, "this order belongs to someone else")
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (a *API) createOrder(w http.ResponseWriter, r *http.Request, u user) {
	var in struct {
		Item       string `json:"item"`
		Quantity   int    `json:"quantity"`
		TotalCents int    `json:"total_cents"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "body must be a JSON order")
		return
	}
	if strings.TrimSpace(in.Item) == "" {
		writeError(w, http.StatusBadRequest, "item is required")
		return
	}
	// SEAM-DEMO-2: unhandled input. A quantity of zero divides by zero and
	// surfaces as a 500 instead of a 400, unless the API is fixed. A missing
	// quantity is zero too.
	if a.fixed && in.Quantity == 0 {
		writeError(w, http.StatusBadRequest, "quantity is required and must not be zero")
		return
	}
	unit := in.TotalCents / in.Quantity

	a.mu.Lock()
	o := Order{ID: a.next, Owner: u.Name, Item: in.Item, Quantity: in.Quantity, TotalCents: in.TotalCents, UnitCents: unit}
	a.orders[o.ID] = o
	a.next++
	a.mu.Unlock()
	writeJSON(w, http.StatusCreated, o)
}

func (a *API) listUsers(w http.ResponseWriter, _ *http.Request, u user) {
	// SEAM-DEMO-3: broken function-level authorization. Any signed-in user
	// can list users; the admin role is never checked, unless the API is fixed.
	if a.fixed && u.Role != "admin" {
		writeError(w, http.StatusForbidden, "admin only")
		return
	}
	users := []user{}
	for _, u := range demoTokens {
		users = append(users, u)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
	writeJSON(w, http.StatusOK, users)
}

func (a *API) debugConfig(w http.ResponseWriter, r *http.Request) {
	if a.fixed {
		http.NotFound(w, r)
		return
	}
	// SEAM-DEMO-4: unauthenticated debug endpoint that exposes a secret.
	// The value is fake and exists only so a scanner has something to find.
	writeJSON(w, http.StatusOK, map[string]string{
		"environment":     "demo",
		"signing_secret":  "seamline-demo-not-a-real-secret",
		"database_url":    "postgres://demo:demo@db.example.test/orders",
		"debug_endpoints": "enabled",
	})
}

// auth resolves the bearer token to a user: a static demo token, or in
// issuer mode a verified access token from the API's realm.
func (a *API) auth(next func(http.ResponseWriter, *http.Request, user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		u, known := demoTokens[token]
		if a.verifier != nil {
			known = false
			if claims, err := a.verifier.Verify(token); ok && err == nil && claims.Username != "" {
				u, known = user{Name: claims.Username, Role: "customer"}, true
				if claims.HasRole("admin") {
					u.Role = "admin"
				}
			}
		}
		if !ok || !known {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "a valid bearer token is required")
			return
		}
		next(w, r, u)
	}
}

// recoverer turns a panic into a 500 response.
func recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// CredentialPresented is the response header in which /healthz says whether
// the request carried a credential.
const CredentialPresented = "X-Demo-Credential-Presented"
