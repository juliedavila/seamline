package orchestrator

import "testing"

// Claim: a harness built into an image, where there is no Git checkout,
// reports the version and commit the build was given.
func TestAStampedBuildReportsItsVersion(t *testing.T) {
	for _, c := range []struct{ stamped, revision, want string }{
		{"0.1.2", "0123456789abcdef0123456789abcdef01234567", "0.1.2+0123456789ab"},
		{"0.1.2", "", "0.1.2"},
		{"0.1.2", "short", "0.1.2"},
	} {
		if got := harnessVersion(c.stamped, c.revision); got != c.want {
			t.Errorf("harnessVersion(%q, %q) = %q, want %q", c.stamped, c.revision, got, c.want)
		}
	}
	// With nothing stamped it falls back to what the Go build recorded.
	if got := harnessVersion("", ""); got == "" {
		t.Error("no version at all")
	}
}
