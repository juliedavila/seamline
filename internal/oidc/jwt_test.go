package oidc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/oidc"
	"github.com/juliedavila/seamline/internal/oidc/oidctest"
)

func realm(t *testing.T, name string) *oidctest.Server {
	t.Helper()
	s := oidctest.New(name, "orders-web", "http://app.example.test/callback", map[string]oidctest.User{
		"alice": {Password: "pw-alice", Roles: []string{"customer"}},
		"admin": {Password: "pw-admin", Roles: []string{"admin"}},
	})
	t.Cleanup(s.Close)
	return s
}

func TestVerifyAcceptsAGoodToken(t *testing.T) {
	idp := realm(t, "test")
	v := &oidc.Verifier{Issuer: idp.Issuer(), ClientID: "orders-web"}
	c, err := v.Verify(idp.Mint("admin", time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if c.Username != "admin" || !c.HasRole("admin") || c.HasRole("customer") || c.Issuer != idp.Issuer() {
		t.Fatalf("claims: %+v", c)
	}
}

func TestVerifyRejects(t *testing.T) {
	idp, other := realm(t, "test"), realm(t, "other")
	good := idp.Mint("alice", time.Minute)
	parts := strings.Split(good, ".")
	cases := map[string]struct {
		v     *oidc.Verifier
		token string
		want  string
	}{
		"token from another realm":    {&oidc.Verifier{Issuer: idp.Issuer()}, other.Mint("alice", time.Minute), "not trusted"},
		"expired token":               {&oidc.Verifier{Issuer: idp.Issuer()}, idp.Mint("alice", -time.Minute), "expired"},
		"token for another client":    {&oidc.Verifier{Issuer: idp.Issuer(), ClientID: "someone-else"}, good, "not this client"},
		"tampered claims":             {&oidc.Verifier{Issuer: idp.Issuer()}, parts[0] + "." + parts[1] + "A." + parts[2], ""},
		"signature from another key":  {&oidc.Verifier{Issuer: idp.Issuer()}, parts[0] + "." + parts[1] + "." + strings.Split(other.Mint("alice", time.Minute), ".")[2], "signature"},
		"unsigned (alg none) token":   {&oidc.Verifier{Issuer: idp.Issuer()}, "eyJhbGciOiJub25lIn0." + parts[1] + ".", "unsupported"},
		"not a token":                 {&oidc.Verifier{Issuer: idp.Issuer()}, "demo-alice", "not a JWT"},
		"issuer that publishes no id": {&oidc.Verifier{Issuer: other.Issuer()}, forgeIssuer(t, idp, other), ""},
	}
	for name, c := range cases {
		_, err := c.v.Verify(c.token)
		if err == nil {
			t.Errorf("%s: token was accepted", name)
		} else if c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", name, err, c.want)
		}
	}
}

// forgeIssuer returns a token signed by one realm's key, which a verifier
// for the other realm must refuse.
func forgeIssuer(t *testing.T, signer, _ *oidctest.Server) string {
	t.Helper()
	return signer.Mint("alice", time.Minute)
}

func TestUnverifiedReadsClaimsOnly(t *testing.T) {
	idp := realm(t, "test")
	c, err := oidc.Unverified(idp.Mint("alice", time.Minute))
	if err != nil || c.Issuer != idp.Issuer() || c.Username != "alice" || time.Until(c.ExpiresAt()) <= 0 {
		t.Fatalf("claims %+v, err %v", c, err)
	}
	if _, err := oidc.Unverified("nope"); err == nil {
		t.Fatal("expected an error for a non-token")
	}
}

func TestDiscoverChecksTheIssuerName(t *testing.T) {
	idp := realm(t, "test")
	if _, err := oidc.Discover(context.Background(), idp.Client(), idp.Issuer()); err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.Discover(context.Background(), idp.Client(), idp.URL+"/realms/missing"); err == nil {
		t.Fatal("expected an error for an unknown realm")
	}
}

func TestAudienceAndRawClaims(t *testing.T) {
	idp := realm(t, "ci")
	v := &oidc.Verifier{Issuer: idp.Issuer(), Audience: "https://seamline.example.test"}
	one := idp.MintClaims(map[string]any{"aud": "https://seamline.example.test", "repository_id": "42"}, time.Minute)
	list := idp.MintClaims(map[string]any{"aud": []string{"other", "https://seamline.example.test"}}, time.Minute)
	claims, err := v.VerifyClaims(one)
	if err != nil || claims["repository_id"] != "42" {
		t.Fatalf("claims %v err %v", claims, err)
	}
	if _, err := v.VerifyClaims(list); err != nil {
		t.Fatalf("audience list: %v", err)
	}
	for name, token := range map[string]string{
		"another audience": idp.MintClaims(map[string]any{"aud": "https://elsewhere.example.test"}, time.Minute),
		"no audience":      idp.MintClaims(map[string]any{}, time.Minute),
		"expired":          idp.MintClaims(map[string]any{"aud": "https://seamline.example.test"}, -time.Minute),
	} {
		if _, err := v.VerifyClaims(token); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
