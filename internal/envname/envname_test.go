package envname

import "testing"

func TestProduction(t *testing.T) {
	for _, name := range []string{"prod", "production", "live", "prd", "PROD", "Production", " live "} {
		if !Production(name) {
			t.Errorf("%q should count as production", name)
		}
	}
	for _, name := range []string{"", "staging", "preprod", "pre-production", "qa", "dev", "nonprod", "product-test"} {
		if Production(name) {
			t.Errorf("%q should not count as production", name)
		}
	}
}
