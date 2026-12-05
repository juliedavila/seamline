// Package jobio moves a job's files in and out of a plugin task that has no
// shared disk with the orchestrator. Two small helper containers sit beside
// the plugin: one fetches the job file before the plugin starts, the other
// sends the plugin's output back after it exits. Both use presigned URLs,
// so the task needs no cloud credentials, and the plugin container is never
// given the URLs.
//
// The plugin image is used unchanged, but its command is started through
// Run, which leaves a marker when the plugin exits. The collecting helper
// waits for that marker. This avoids depending on the platform to start one
// container after another has exited, which platforms bound to a few minutes.
package jobio

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Limits on what moves in either direction.
const (
	MaxInput   = 16 << 20  // one fetched file
	MaxOutput  = 256 << 20 // the plugin's whole output, uncompressed
	MaxEntries = 10000     // files in the plugin's output
)

// The limits as the code reads them. They are variables so that a test can
// lower a limit.
var (
	maxInput   int64 = MaxInput
	maxOutput  int64 = MaxOutput
	maxEntries       = MaxEntries
)

var client = &http.Client{Timeout: 5 * time.Minute}

func checkURL(raw string, allowHTTP bool) error {
	if strings.HasPrefix(raw, "https://") || (allowHTTP && strings.HasPrefix(raw, "http://")) {
		return nil
	}
	return errors.New("URL must be https")
}

// ExitMarker is the file Run leaves in the work directory when the plugin
// has exited. It holds the exit code.
const ExitMarker = ".seamline-exit"

// HelperPath is where Fetch installs this program inside the shared
// directory, for the plugin container to start its command through.
const HelperPath = "bin/seamline-io"

// Fetch prepares a task's shared directory: it downloads the job file, and
// the OpenAPI document if there is one, into dir/in, creates dir/work
// writable by the plugin, which runs as another user, and installs a copy
// of the running program at dir/bin/seamline-io.
func Fetch(dir, jobURL, openapiURL, proxyURL string, allowHTTP bool) error {
	in, work := filepath.Join(dir, "in"), filepath.Join(dir, "work")
	if err := os.MkdirAll(in, 0o755); err != nil {
		return err
	}
	if self, err := os.Executable(); err == nil {
		if err := installHelper(self, filepath.Join(dir, filepath.FromSlash(HelperPath))); err != nil {
			return fmt.Errorf("install helper: %w", err)
		}
	}
	if err := os.MkdirAll(work, 0o777); err != nil {
		return err
	}
	// MkdirAll is subject to the umask; the plugin must be able to write.
	if err := os.Chmod(work, 0o777|os.ModeSticky); err != nil {
		return err
	}
	if err := download(jobURL, filepath.Join(in, "job.json"), allowHTTP); err != nil {
		return fmt.Errorf("job file: %w", err)
	}
	if openapiURL != "" {
		if err := download(openapiURL, filepath.Join(in, "openapi.json"), allowHTTP); err != nil {
			return fmt.Errorf("OpenAPI document: %w", err)
		}
	}
	if proxyURL != "" {
		// The plugin's proxy address, which carries its ticket. It comes
		// by file so that it is never in the task's own description.
		if err := download(proxyURL, filepath.Join(in, ProxyFile), allowHTTP); err != nil {
			return fmt.Errorf("proxy address: %w", err)
		}
	}
	return nil
}

// ProxyFile is the name, under in/, of the file holding the plugin's proxy
// address. ProxyFileEnv names the variable that tells Run where it is.
const (
	ProxyFile    = "proxy"
	ProxyFileEnv = "SEAMLINE_PROXY_FILE"
)

// pluginEnv is the environment the plugin starts with. When the proxy
// address was delivered as a file, it is read into SEAMLINE_PROXY here and
// the file is removed, so the plugin sees what it would see under any
// other runner.
func pluginEnv() ([]string, error) {
	env := os.Environ()
	file := os.Getenv(ProxyFileEnv)
	if file == "" {
		return env, nil
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.New("the proxy address file could not be read")
	}
	_ = os.Remove(file)
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, ProxyFileEnv+"=") && !strings.HasPrefix(kv, "SEAMLINE_PROXY=") {
			out = append(out, kv)
		}
	}
	return append(out, "SEAMLINE_PROXY="+strings.TrimSpace(string(raw))), nil
}

func installHelper(self, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	src, err := os.Open(self)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	return os.Chmod(dest, 0o755)
}

// Run starts the plugin's own command, waits for it, records its exit code
// in the work directory's exit marker and returns the code.
func Run(workDir string, argv []string) int {
	code := 1
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "seamline-io: no command to run")
	} else {
		cmd := exec.CommandContext(context.Background(), argv[0], argv[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		env, err := pluginEnv()
		if err == nil {
			cmd.Env = env
			err = cmd.Run()
		}
		var ee *exec.ExitError
		switch {
		case err == nil:
			code = 0
		case errors.As(err, &ee) && ee.ExitCode() >= 0:
			code = ee.ExitCode()
		default:
			fmt.Fprintln(os.Stderr, "seamline-io:", err)
		}
	}
	// Written whole and then renamed, so the collector never sees half of it.
	marker := filepath.Join(workDir, ExitMarker)
	err := os.WriteFile(marker+".tmp", []byte(fmt.Sprintf("%d\n", code)), 0o644)
	if err == nil {
		err = os.Rename(marker+".tmp", marker)
	}
	if err != nil {
		// The collector waits for this file; say why it is not coming.
		fmt.Fprintln(os.Stderr, "seamline-io: exit marker not written:", err)
	}
	return code
}

// WaitForExit waits until the plugin's exit marker appears in workDir, or
// the time runs out. It reports whether the marker appeared.
func WaitForExit(workDir string, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		if _, err := os.Stat(filepath.Join(workDir, ExitMarker)); err == nil {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func download(raw, file string, allowHTTP bool) error {
	if err := checkURL(raw, allowHTTP); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
	if err != nil {
		return errors.New("download failed") // the error text would include the signed URL
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("download failed") // the error text would include the signed URL
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download answered status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInput+1))
	if err != nil {
		return errors.New("download was cut short")
	}
	if int64(len(body)) > maxInput {
		return errors.New("file is larger than the limit")
	}
	return os.WriteFile(file, body, 0o644)
}

// Pack returns a gzipped tar of workDir/out, with every path starting
// "out/". Only regular files and directories are included. A missing out
// directory gives an empty archive: the plugin produced nothing.
func Pack(workDir string) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	root := filepath.Join(workDir, "out")
	var total int64
	entries := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && path == root {
				return fs.SkipAll
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil // directories are implied; links and devices are left out
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(workDir, path)
		if err != nil {
			return err
		}
		entries++
		total += info.Size()
		if entries > maxEntries || total > maxOutput {
			return errors.New("the plugin's output is larger than the limit")
		}
		if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Size: info.Size(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		// CopyN: a file that grows while being read cannot overrun its header.
		_, err = io.CopyN(tw, f, info.Size())
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Collect packs workDir/out and uploads it to outURL.
func Collect(workDir, outURL string, allowHTTP bool) error {
	if err := checkURL(outURL, allowHTTP); err != nil {
		return err
	}
	archive, err := Pack(workDir)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, outURL, bytes.NewReader(archive))
	if err != nil {
		return errors.New("upload URL is malformed")
	}
	req.ContentLength = int64(len(archive))
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("upload failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upload answered status %d", resp.StatusCode)
	}
	return nil
}

// Unpack extracts an archive made by Pack into workDir. The archive comes
// from a task the plugin ran in, so nothing in it is trusted: only regular
// files under out/ are written, paths cannot leave workDir, and sizes are
// capped.
func Unpack(archive io.Reader, workDir string) error {
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return errors.New("output archive is not gzip")
	}
	tr := tar.NewReader(gz)
	var total int64
	entries := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.New("output archive is damaged")
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		name, err := plainOutName(h)
		if err != nil {
			return err
		}
		entries++
		total += h.Size
		if entries > maxEntries || h.Size < 0 || total > maxOutput {
			return errors.New("output archive is larger than the limit")
		}
		dest := filepath.Join(workDir, filepath.FromSlash(name))
		// The header's size is a claim; the copy stops at the cap regardless.
		if err := writeEntry(tr, dest, h.Size, maxOutput-total+h.Size+1); err != nil {
			return err
		}
	}
}

// plainOutName returns the cleaned name of an archive entry, or an error
// when the entry is not a regular file under out/.
func plainOutName(h *tar.Header) (string, error) {
	name := filepath.ToSlash(filepath.Clean(filepath.FromSlash(h.Name)))
	if h.Typeflag != tar.TypeReg || !strings.HasPrefix(name, "out/") || strings.Contains(h.Name, "..") || filepath.IsAbs(h.Name) || strings.ContainsRune(h.Name, 0) {
		return "", fmt.Errorf("output archive holds an entry that is not a plain file under out/: %q", h.Name)
	}
	return name, nil
}

// writeEntry writes one archive entry to dest. It reads at most limit bytes
// and fails unless exactly size bytes arrive.
func writeEntry(tr io.Reader, dest string, size, limit int64) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(tr, limit))
	// A close that fails means the file was not all written.
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || n != size {
		return errors.New("output archive is damaged")
	}
	return nil
}
