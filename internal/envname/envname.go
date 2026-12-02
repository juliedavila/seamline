// Package envname holds the one rule every component applies to an
// environment name: Seamline never works against production.
//
// The orchestrator, the identity broker and the scope proxy each refuse a
// production environment on their own, so that no single component has to
// be trusted for it. They share this definition so the three checks cannot
// disagree about which names count.
package envname

import "strings"

// Production reports whether the name is a production environment. Case and
// surrounding space do not matter.
func Production(env string) bool {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "prod", "production", "live", "prd":
		return true
	}
	return false
}
