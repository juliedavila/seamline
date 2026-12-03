package main

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

// TestMain lets a test run this binary as the seamline command.
func TestMain(m *testing.M) {
	if os.Getenv("SEAMLINE_TEST_AS_MAIN") == "1" {
		os.Args = append([]string{"seamline"}, os.Args[1:]...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Claim: exit code 2 means a partial scan and nothing else. A flag that
// does not parse is 1, "could not start", for every command.
func TestABadFlagIsExitCodeOne(t *testing.T) {
	for _, args := range [][]string{
		{"run", "-no-such-flag"},
		{"gate", "-no-such-flag"},
		{"serve", "-max-concurrent", "many"},
		{"keygen", "-no-such-flag"},
		{"no-such-command"},
	} {
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), "SEAMLINE_TEST_AS_MAIN=1")
		err := cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Errorf("%v: %v, want exit code 1", args, err)
		}
	}
}
