package jobio

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lower sets a limit for one test and puts the real one back afterwards.
// Tests that use it must not run in parallel.
func lower[T any](t *testing.T, limit *T, to T) {
	t.Helper()
	real := *limit
	*limit = to
	t.Cleanup(func() { *limit = real })
}

// filesArchive builds an archive with one file under out/ for each size.
func filesArchive(t *testing.T, sizes ...int) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i, size := range sizes {
		h := &tar.Header{Name: fmt.Sprintf("out/f%d", i), Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(size)}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(bytes.Repeat([]byte("x"), size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// outputFiles writes one file into work/out for each size.
func outputFiles(t *testing.T, work string, sizes ...int) {
	t.Helper()
	out := filepath.Join(work, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	for i, size := range sizes {
		if err := os.WriteFile(filepath.Join(out, fmt.Sprintf("f%d", i)), bytes.Repeat([]byte("x"), size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// unpackedSizes returns the size of each file Unpack left in dir/out.
func unpackedSizes(t *testing.T, dir string) []int64 {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	var sizes []int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, info.Size())
	}
	return sizes
}

// Claim: the limits in force are the published ones. The tests below lower
// them to keep their inputs small.
func TestTheLimitsInForceAreThePublishedOnes(t *testing.T) {
	if maxInput != MaxInput || maxOutput != MaxOutput || maxEntries != MaxEntries {
		t.Fatalf("limits in force: input %d, output %d, entries %d", maxInput, maxOutput, maxEntries)
	}
}

// Claim: the size limit on a fetched file is inclusive. A file of exactly
// the limit arrives whole and one byte more is refused.
func TestFetchAcceptsAFileOfExactlyTheSizeLimitAndRefusesOneByteMore(t *testing.T) {
	lower(t, &maxInput, 1024)
	s := &store{objects: map[string][]byte{
		"/exact": bytes.Repeat([]byte("x"), 1024),
		"/over":  bytes.Repeat([]byte("x"), 1025),
	}}
	srv := httptest.NewServer(s)
	defer srv.Close()

	task := t.TempDir()
	if err := Fetch(task, srv.URL+"/exact", "", "", true); err != nil {
		t.Fatalf("a file of exactly the limit was refused: %v", err)
	}
	info, err := os.Stat(filepath.Join(task, "in", "job.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 1024 {
		t.Fatalf("the job file is %d bytes, want 1024", info.Size())
	}
	err = Fetch(t.TempDir(), srv.URL+"/over", "", "", true)
	if err == nil || !strings.Contains(err.Error(), "larger than the limit") {
		t.Fatalf("a file one byte over the limit: %v", err)
	}
}

// Claim: the limit on the number of output files is inclusive, on both
// sides. Exactly that many files are packed and unpacked, empty files
// included. One file more is refused.
func TestPackAndUnpackAcceptExactlyTheEntryLimitAndRefuseOneMore(t *testing.T) {
	lower(t, &maxEntries, 5)
	work := t.TempDir()
	outputFiles(t, work, 0, 0, 0, 0, 0)
	packed, err := Pack(work)
	if err != nil {
		t.Fatalf("exactly the entry limit was not packed: %v", err)
	}
	local := t.TempDir()
	if err := Unpack(bytes.NewReader(packed), local); err != nil {
		t.Fatalf("exactly the entry limit was not unpacked: %v", err)
	}
	if n := len(unpackedSizes(t, local)); n != 5 {
		t.Fatalf("%d files unpacked, want 5", n)
	}

	outputFiles(t, work, 0, 0, 0, 0, 0, 0)
	if _, err := Pack(work); err == nil {
		t.Fatal("one file over the entry limit was packed")
	}
	err = Unpack(bytes.NewReader(filesArchive(t, 0, 0, 0, 0, 0, 0)), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "larger than the limit") {
		t.Fatalf("one file over the entry limit: %v", err)
	}
}

// Claim: the limit on the size of the output is inclusive, on both sides,
// and counts the whole output, not one file. Files that add up to exactly
// the limit are packed and unpacked whole. One byte more is refused.
func TestPackAndUnpackAcceptExactlyTheSizeLimitAndRefuseOneByteMore(t *testing.T) {
	lower(t, &maxOutput, 4096)
	work := t.TempDir()
	outputFiles(t, work, 1000, 3096)
	packed, err := Pack(work)
	if err != nil {
		t.Fatalf("output of exactly the limit was not packed: %v", err)
	}
	local := t.TempDir()
	if err := Unpack(bytes.NewReader(packed), local); err != nil {
		t.Fatalf("output of exactly the limit was not unpacked: %v", err)
	}
	if got := unpackedSizes(t, local); len(got) != 2 || got[0] != 1000 || got[1] != 3096 {
		t.Fatalf("unpacked file sizes %v, want [1000 3096]", got)
	}

	outputFiles(t, work, 1000, 3096, 1)
	if _, err := Pack(work); err == nil {
		t.Fatal("output one byte over the limit was packed")
	}
	err = Unpack(bytes.NewReader(filesArchive(t, 1000, 3096, 1)), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "larger than the limit") {
		t.Fatalf("output one byte over the limit: %v", err)
	}
}
