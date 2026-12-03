package jobio

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// Claim: a plugin started through the helper gets its proxy address from a
// file, sees it as SEAMLINE_PROXY like under any other runner, and the
// file is gone once the plugin has started.
func TestTheProxyAddressArrivesByFile(t *testing.T) {
	const address = "http://run1-fake:slt1.payload.signature@proxy.seamline.internal:8080"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/job.json":
			_, _ = w.Write([]byte(`{}`))
		case "/proxy":
			_, _ = w.Write([]byte(address + "\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	task := t.TempDir()
	if err := Fetch(task, srv.URL+"/job.json", "", srv.URL+"/proxy", true); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(task, "in", ProxyFile)
	work := filepath.Join(task, "work")
	seen := filepath.Join(work, "seen")
	t.Setenv(ProxyFileEnv, file)
	t.Setenv("SEAMLINE_PROXY", "") // whatever was there is replaced
	script := `printf '%s|%s' "$SEAMLINE_PROXY" "$` + ProxyFileEnv + `" > "` + seen + `"`
	if code := Run(work, []string{"/bin/sh", "-c", script}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	got, _ := os.ReadFile(seen)
	if string(got) != address+"|" {
		t.Fatalf("the plugin saw %q", got)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("the proxy address file is still there after the plugin started")
	}
	// A file that cannot be read stops the plugin from starting bare.
	t.Setenv(ProxyFileEnv, filepath.Join(task, "in", "missing"))
	if code := Run(work, []string{"/bin/sh", "-c", "exit 0"}); code == 0 {
		t.Fatal("the plugin ran without its proxy address")
	}
}
