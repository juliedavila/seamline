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

// inOneSecond runs try with the current Unix second and repeats it until the
// clock did not move on meanwhile, so a claim set to that second is checked
// in that second. It never waits.
func inOneSecond(t *testing.T, try func(now int64) error) error {
	t.Helper()
	for range 10 {
		now := time.Now().Unix()
		err := try(now)
		if time.Now().Unix() == now {
			return err
		}
	}
	t.Fatal("the clock moved on during every attempt")
	return nil
}

func TestVerifyRefusesATokenFromTheSecondItExpires(t *testing.T) {
	idp := realm(t, "test")
	v := &oidc.Verifier{Issuer: idp.Issuer()}
	err := inOneSecond(t, func(now int64) error {
		_, err := v.Verify(idp.MintClaims(map[string]any{"exp": now}, 0))
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("a token expiring this second: err %v, want expired", err)
	}
	err = inOneSecond(t, func(now int64) error {
		_, err := v.Verify(idp.MintClaims(map[string]any{"exp": now + 1}, 0))
		return err
	})
	if err != nil {
		t.Fatalf("a token with one second left: %v", err)
	}
}

func TestVerifyAllowsThirtySecondsOfClockDifferenceBeforeNotBefore(t *testing.T) {
	idp := realm(t, "test")
	v := &oidc.Verifier{Issuer: idp.Issuer()}
	mint := func(nbf int64) string {
		return idp.MintClaims(map[string]any{"nbf": nbf}, time.Hour)
	}
	if _, err := v.Verify(mint(time.Now().Unix() - 60)); err != nil {
		t.Fatalf("a token valid since a minute ago: %v", err)
	}
	err := inOneSecond(t, func(now int64) error {
		_, err := v.Verify(mint(now + 30))
		return err
	})
	if err != nil {
		t.Fatalf("a token valid from 30 seconds ahead: %v", err)
	}
	err = inOneSecond(t, func(now int64) error {
		_, err := v.Verify(mint(now + 31))
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "not valid yet") {
		t.Fatalf("a token valid from 31 seconds ahead: err %v, want not valid yet", err)
	}
	if _, err := v.Verify(mint(time.Now().Unix() + 3600)); err == nil || !strings.Contains(err.Error(), "not valid yet") {
		t.Fatalf("a token valid from an hour ahead: err %v, want not valid yet", err)
	}
}

func TestAnAudienceListWithoutOursIsRefused(t *testing.T) {
	idp := realm(t, "ci")
	v := &oidc.Verifier{Issuer: idp.Issuer(), Audience: "https://seamline.example.test"}
	for name, aud := range map[string]any{
		"a list of other audiences": []string{"https://elsewhere.example.test", "https://another.example.test"},
		"a list with a number":      []any{7, "https://elsewhere.example.test"},
		"an empty list":             []string{},
		"a number":                  7,
	} {
		_, err := v.Verify(idp.MintClaims(map[string]any{"aud": aud}, time.Minute))
		if err == nil || !strings.Contains(err.Error(), "another audience") {
			t.Errorf("%s: err %v, want another audience", name, err)
		}
	}
}

// Claim: a token with no expiry is refused, and the reason says so.
func TestVerifyRefusesATokenWithNoExpiryAndSaysWhy(t *testing.T) {
	idp := realm(t, "test")
	v := &oidc.Verifier{Issuer: idp.Issuer()}
	_, err := v.Verify(idp.MintClaims(map[string]any{"exp": 0}, 0))
	if err == nil || !strings.Contains(err.Error(), "no expiry") {
		t.Fatalf("a token with no expiry: err %v, want no expiry", err)
	}
}
