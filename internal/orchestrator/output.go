// Reading what a plugin left behind. The work directory was writable by the
// plugin, so every file in it is hostile input: it may be a link to one of
// the harness's own files, a pipe that never delivers, or far too large.

package orchestrator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Limits on a plugin's output files.
const (
	maxSummaryBytes  = 1 << 20   // out/summary.json
	maxFindingsBytes = 256 << 20 // out/findings.jsonl
)

// openOutput opens one of a plugin's output files, or says why it will not.
// It accepts a plain file directly inside a plain out directory, within the
// size limit, and nothing else. A missing file is os.ErrNotExist.
func openOutput(workDir, name string, max int64) (*os.File, error) {
	dir := filepath.Join(workDir, "out")
	if info, err := os.Lstat(dir); err != nil {
		return nil, err
	} else if !info.IsDir() {
		// A link here would point every read below it somewhere else.
		return nil, errors.New("the plugin's out directory is not a plain directory")
	}
	// No link is followed and nothing blocks: a pipe with no writer opens
	// at once and is then refused for not being a regular file.
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|openOutputFlags, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("out/%s cannot be read as a plain file", name)
	}
	info, err := f.Stat()
	switch {
	case err != nil:
		f.Close()
		return nil, err
	case !info.Mode().IsRegular():
		f.Close()
		return nil, fmt.Errorf("out/%s is not a plain file", name)
	case info.Size() > max:
		f.Close()
		return nil, fmt.Errorf("out/%s is larger than the %d MB limit", name, max>>20)
	}
	return f, nil
}

// readSummary returns a plugin's summary, or nil when it left none. A
// summary is a JSON object; a file that is anything else is an error.
func readSummary(workDir string) (json.RawMessage, error) {
	f, err := openOutput(workDir, "summary.json", maxSummaryBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The size was checked, and the read is capped as well.
	b, err := io.ReadAll(io.LimitReader(f, maxSummaryBytes+1))
	if err != nil || len(b) > maxSummaryBytes {
		return nil, errors.New("out/summary.json cannot be read within its size limit")
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(b, &object) != nil || object == nil {
		return nil, errors.New("out/summary.json is not a JSON object")
	}
	return json.RawMessage(bytes.TrimSpace(b)), nil
}
