package server_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/testneed"
)

// Claim: the Action never puts a bearer token on curl's command line,
// where any process on a shared runner could read it.
func TestTheActionKeepsTokensOffTheCommandLine(t *testing.T) {
	testneed.Tools(t, "curl")
	real, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t, false)
	bin := t.TempDir()
	argv := filepath.Join(bin, "argv.log")
	wrapper := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + argv + "'\nexec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, _, _ := runAction(t, r, nil, map[string]string{"PATH": bin + ":" + os.Getenv("PATH")})
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	seen, err := os.ReadFile(argv)
	if err != nil || len(seen) == 0 {
		t.Fatalf("the wrapper saw no curl calls: %v", err)
	}
	if strings.Contains(string(seen), "Bearer") || strings.Contains(string(seen), "runner-request-token") || strings.Contains(string(seen), "eyJ") {
		t.Fatalf("a token is on curl's command line:\n%s", seen)
	}
	// The minted token is masked in the job log.
	if !strings.Contains(out, "::add-mask::eyJ") {
		t.Errorf("the workload token was not masked:\n%s", out)
	}
}

// Claim: the Action sends the workload token only to an HTTPS harness, or
// to one on this machine.
func TestTheActionRefusesAPlainHTTPHarness(t *testing.T) {
	r := newRig(t, false)
	code, out, _, _ := runAction(t, r, nil, map[string]string{"SEAMLINE_URL": "http://harness.example.test"})
	if code != 1 || !strings.Contains(out, "must be https://") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}
