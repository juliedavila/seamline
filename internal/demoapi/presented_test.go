package demoapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Claim: /healthz says whether a credential reached the app, so the smoke
// test can tell a dropped credential from a refused one.
func TestHealthSaysWhetherACredentialArrived(t *testing.T) {
	srv := httptest.NewServer(New().Handler())
	defer srv.Close()
	for _, c := range []struct{ header, value, want string }{
		{"", "", "false"},
		{"Authorization", "Bearer anything", "true"},
		{"Cookie", "session=anything", "true"},
	} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/healthz", nil)
		if c.header != "" {
			req.Header.Set(c.header, c.value)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get(CredentialPresented); got != c.want {
			t.Errorf("%s %q: header says %q, want %q", c.header, c.value, got, c.want)
		}
	}
}
