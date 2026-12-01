package demoapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/oidc/oidctest"
)

func call(t *testing.T, h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthRequired(t *testing.T) {
	h := New().Handler()
	for _, p := range []string{"/whoami", "/orders", "/orders/1", "/admin/users"} {
		if rec := call(t, h, "GET", p, "", ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token: status %d, want 401", p, rec.Code)
		}
	}
	if rec := call(t, h, "GET", "/whoami", "not-a-token", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("bad token: status %d, want 401", rec.Code)
	}
}

func TestListShowsOnlyOwnOrders(t *testing.T) {
	rec := call(t, New().Handler(), "GET", "/orders", "demo-alice", "")
	var orders []Order
	if err := json.Unmarshal(rec.Body.Bytes(), &orders); err != nil {
		t.Fatal(err)
	}
	if len(orders) != 1 || orders[0].Owner != "alice" {
		t.Fatalf("alice sees %+v", orders)
	}
}

func TestCreateOrder(t *testing.T) {
	h := New().Handler()
	rec := call(t, h, "POST", "/orders", "demo-alice", `{"item":"mouse","quantity":2,"total_cents":5000}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var o Order
	_ = json.Unmarshal(rec.Body.Bytes(), &o)
	if o.Owner != "alice" || o.UnitCents != 2500 {
		t.Fatalf("created %+v", o)
	}
	if rec := call(t, h, "POST", "/orders", "demo-alice", `{"item":" ","quantity":1,"total_cents":1}`); rec.Code != http.StatusBadRequest {
		t.Errorf("blank item: status %d, want 400", rec.Code)
	}
}

// The tests below assert that each seeded flaw is present. If one fails, the
// demo no longer proves what demo/FLAWS.md says it proves.

func TestSeededFlaw1_BrokenObjectLevelAuthorization(t *testing.T) {
	rec := call(t, New().Handler(), "GET", "/orders/1", "demo-bob", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"owner":"alice"`) {
		t.Fatalf("bob should be able to read alice's order (seeded flaw): %d %s", rec.Code, rec.Body)
	}
}

func TestSeededFlaw2_ServerErrorOnZeroQuantity(t *testing.T) {
	rec := call(t, New().Handler(), "POST", "/orders", "demo-alice", `{"item":"cable","quantity":0,"total_cents":100}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("quantity 0 should produce a 500 (seeded flaw): %d", rec.Code)
	}
}

func TestSeededFlaw3_BrokenFunctionLevelAuthorization(t *testing.T) {
	rec := call(t, New().Handler(), "GET", "/admin/users", "demo-bob", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("a customer should reach the admin endpoint (seeded flaw): %d", rec.Code)
	}
}

func TestSeededFlaw4_UnauthenticatedDebugEndpoint(t *testing.T) {
	rec := call(t, New().Handler(), "GET", "/debug/config", "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "signing_secret") {
		t.Fatalf("debug config should be exposed without a token (seeded flaw): %d", rec.Code)
	}
}

func TestOpenAPIDocumentIsValidJSON(t *testing.T) {
	rec := call(t, New().Handler(), "GET", "/openapi.json", "", "")
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("openapi.json: %v", err)
	}
	if _, ok := doc["paths"]; !ok {
		t.Fatal("openapi.json has no paths")
	}
}

func TestIssuerModeAcceptsOnlyItsOwnRealm(t *testing.T) {
	users := map[string]oidctest.User{
		"alice": {Password: "pw", Roles: []string{"customer"}},
		"admin": {Password: "pw", Roles: []string{"admin"}},
	}
	nonprod := oidctest.New("nonprod", "orders-web", "http://orders.example.test/callback", users)
	other := oidctest.New("other", "orders-web", "http://orders.example.test/callback", users)
	defer nonprod.Close()
	defer other.Close()
	srv := httptest.NewServer(NewWithIssuer(nonprod.Issuer(), "orders-web").Handler())
	defer srv.Close()

	whoami := func(token string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if status, body := whoami(nonprod.Mint("admin", time.Minute)); status != 200 || !strings.Contains(body, `"role":"admin"`) {
		t.Errorf("own realm admin: %d %s", status, body)
	}
	if status, body := whoami(nonprod.Mint("alice", time.Minute)); status != 200 || !strings.Contains(body, `"name":"alice"`) || !strings.Contains(body, `"role":"customer"`) {
		t.Errorf("own realm customer: %d %s", status, body)
	}
	for name, token := range map[string]string{
		"another realm": other.Mint("admin", time.Minute),
		"expired":       nonprod.Mint("admin", -time.Minute),
		"static demo":   "demo-admin",
	} {
		if status, _ := whoami(token); status != http.StatusUnauthorized {
			t.Errorf("%s token: status %d, want 401", name, status)
		}
	}
}
