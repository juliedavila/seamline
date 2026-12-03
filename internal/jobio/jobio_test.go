package jobio

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// store is a stand-in for object storage reached by presigned URLs.
type store struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		b, ok := s.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden) // what S3 answers for a bad or expired URL
			return
		}
		_, _ = w.Write(b)
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		s.objects[r.URL.Path] = b
	}
}

func TestFetchCollectUnpackRoundTrip(t *testing.T) {
	s := &store{objects: map[string][]byte{"/job.json": []byte(`{"job_id":"j1"}`), "/openapi.json": []byte(`{"openapi":"3.0.3"}`)}}
	srv := httptest.NewServer(s)
	defer srv.Close()

	task := t.TempDir() // the task's shared volume
	if err := Fetch(task, srv.URL+"/job.json", srv.URL+"/openapi.json", "", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(task, "in", "job.json")); string(b) != `{"job_id":"j1"}` {
		t.Fatalf("job file: %s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(task, "in", "openapi.json")); string(b) != `{"openapi":"3.0.3"}` {
		t.Fatalf("OpenAPI document: %s", b)
	}
	info, err := os.Stat(filepath.Join(task, "work"))
	if err != nil || info.Mode().Perm() != 0o777 {
		t.Fatalf("work directory must be writable by the plugin's user: %v %v", info, err)
	}

	// The plugin writes its output, plus things that must not travel.
	out := filepath.Join(task, "work", "out")
	_ = os.MkdirAll(filepath.Join(out, "evidence", "abc"), 0o755)
	_ = os.WriteFile(filepath.Join(out, "summary.json"), []byte(`{"plugin":"x"}`), 0o600)
	_ = os.WriteFile(filepath.Join(out, "findings.jsonl"), []byte("{}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(out, "evidence", "abc", "request.txt"), []byte("GET /"), 0o644)
	_ = os.Symlink("/etc/passwd", filepath.Join(out, "link"))
	_ = os.WriteFile(filepath.Join(task, "work", "scratch.tmp"), []byte("not output"), 0o644)

	if err := Collect(filepath.Join(task, "work"), srv.URL+"/out.tgz", true); err != nil {
		t.Fatal(err)
	}
	local := t.TempDir() // the orchestrator's side
	if err := Unpack(bytes.NewReader(s.objects["/out.tgz"]), local); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"out/summary.json": `{"plugin":"x"}`, "out/findings.jsonl": "{}\n", "out/evidence/abc/request.txt": "GET /"} {
		if b, _ := os.ReadFile(filepath.Join(local, file)); string(b) != want {
			t.Errorf("%s: %q", file, b)
		}
	}
	for _, absent := range []string{"out/link", "scratch.tmp"} {
		if _, err := os.Lstat(filepath.Join(local, absent)); err == nil {
			t.Errorf("%s travelled with the output", absent)
		}
	}
}

func TestFetchFailures(t *testing.T) {
	s := &store{objects: map[string][]byte{"/job.json": []byte(`{}`), "/big": bytes.Repeat([]byte("x"), MaxInput+1)}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	for name, c := range map[string]struct{ job, doc string }{
		"expired or wrong URL": {srv.URL + "/missing?X-Amz-Signature=secretsig", ""},
		"file over the limit":  {srv.URL + "/big", ""},
		"no URL":               {"", ""},
		"plain HTTP refused":   {"http://example.test/job.json", ""},
		"bad OpenAPI URL":      {srv.URL + "/job.json", srv.URL + "/missing"},
	} {
		err := Fetch(t.TempDir(), c.job, c.doc, "", name != "plain HTTP refused" && name != "no URL")
		if err == nil {
			t.Errorf("%s: fetch succeeded", name)
		} else if strings.Contains(err.Error(), "secretsig") {
			t.Errorf("%s: the error repeats the signed URL: %v", name, err)
		}
	}
	if err := Collect(t.TempDir(), "http://example.test/out", false); err == nil {
		t.Error("collect accepted a plain HTTP URL")
	}
}

func TestAPluginWithNoOutputGivesAnEmptyArchive(t *testing.T) {
	archive, err := Pack(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := Unpack(bytes.NewReader(archive), dir); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("an empty archive produced files")
	}
}

// archive builds a hostile tarball by hand.
func archive(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h := h
		body := []byte("x")
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			_, _ = tw.Write(body)
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestUnpackRefusesHostileArchives(t *testing.T) {
	for name, h := range map[string]tar.Header{
		"path that climbs out":    {Name: "out/../../etc/cron.d/x", Typeflag: tar.TypeReg},
		"absolute path":           {Name: "/etc/passwd", Typeflag: tar.TypeReg},
		"file outside out/":       {Name: "job.json", Typeflag: tar.TypeReg},
		"sibling that looks like": {Name: "output/x", Typeflag: tar.TypeReg},
		"symbolic link":           {Name: "out/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		"hard link":               {Name: "out/link", Typeflag: tar.TypeLink, Linkname: "out/summary.json"},
		"device":                  {Name: "out/dev", Typeflag: tar.TypeChar},
	} {
		dir := t.TempDir()
		if err := Unpack(bytes.NewReader(archive(t, h)), dir); err == nil {
			t.Errorf("%s: unpacked", name)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s: left files behind", name)
		}
	}
	if err := Unpack(strings.NewReader("not an archive"), t.TempDir()); err == nil {
		t.Error("unpacked something that is not an archive")
	}
	// A good entry still unpacks.
	dir := t.TempDir()
	if err := Unpack(bytes.NewReader(archive(t, tar.Header{Name: "out/summary.json", Typeflag: tar.TypeReg})), dir); err != nil {
		t.Fatal(err)
	}
}

func TestRunMarksThePluginsExit(t *testing.T) {
	work := t.TempDir()
	if WaitForExit(work, 0) {
		t.Fatal("marker present before the plugin ran")
	}
	if code := Run(work, []string{"sh", "-c", "exit 2"}); code != 2 {
		t.Fatalf("exit code %d", code)
	}
	if b, _ := os.ReadFile(filepath.Join(work, ExitMarker)); string(b) != "2\n" {
		t.Fatalf("marker %q", b)
	}
	if !WaitForExit(work, 0) {
		t.Fatal("marker not seen")
	}
	// A command that cannot start still leaves a marker, so the collector
	// does not wait out the whole time limit.
	work = t.TempDir()
	if code := Run(work, []string{"/no/such/program"}); code == 0 {
		t.Fatal("a missing program exited 0")
	}
	if !WaitForExit(work, 0) {
		t.Fatal("no marker after a failed start")
	}
	// The marker is not part of the plugin's output.
	_ = os.MkdirAll(filepath.Join(work, "out"), 0o755)
	_ = os.WriteFile(filepath.Join(work, "out", "summary.json"), []byte("{}"), 0o644)
	packed, _ := Pack(work)
	dir := t.TempDir()
	if err := Unpack(bytes.NewReader(packed), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ExitMarker)); err == nil {
		t.Fatal("the exit marker travelled with the output")
	}
}
