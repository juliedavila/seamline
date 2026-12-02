// Package configsrc reads a configuration document from a file or, for
// platforms that deliver configuration and secrets as environment
// variables, from a variable.
package configsrc

import (
	"fmt"
	"os"
	"strings"
)

// Read returns the document a reference names. "env:NAME" reads the
// environment variable NAME; anything else is a file path.
func Read(ref string) ([]byte, error) {
	if name, ok := strings.CutPrefix(ref, "env:"); ok {
		v, set := os.LookupEnv(name)
		if !set || v == "" {
			return nil, fmt.Errorf("environment variable %s is not set", name)
		}
		return []byte(v), nil
	}
	return os.ReadFile(ref)
}
