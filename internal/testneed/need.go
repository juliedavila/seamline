// Package testneed is for tests that need a program on the machine.
package testneed

import (
	"os"
	"os/exec"
	"testing"
)

// Tools skips the test when one of the programs is missing on a person's
// machine, and fails it in CI. A skip there would leave a whole area
// untested behind a green build.
func Tools(t testing.TB, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("%s is not installed, and in CI this test must run", name)
			}
			t.Skipf("%s is not installed", name)
		}
	}
}
