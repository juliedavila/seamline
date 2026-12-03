package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// The list of used workload tokens is kept on disk as well as in memory, so
// that a restart does not let a captured token start one more run. Each
// entry is a hash of the issuer and the token's ID, with the time after
// which the token has expired anyway.

func usedKey(issuer, jti string) string {
	sum := sha256.Sum256([]byte(issuer + "\x00" + jti))
	return hex.EncodeToString(sum[:])
}

func (s *Server) seenFile() string {
	if s.Orch == nil || s.Orch.StateDir == "" {
		return "" // nowhere to keep it: memory only
	}
	return filepath.Join(s.Orch.StateDir, "used-tokens.json")
}

// loadSeen reads the list once. The caller holds s.mu.
func (s *Server) loadSeen() error {
	if s.seenLoaded {
		return nil
	}
	file := s.seenFile()
	if file == "" {
		s.seenLoaded = true
		return nil
	}
	raw, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		s.seenLoaded = true
		return nil
	}
	if err != nil {
		return err
	}
	var onDisk map[string]int64
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		return errors.New("used-tokens.json is not valid; remove it only if no token issued before now can still be valid")
	}
	for key, exp := range onDisk {
		s.seen[key] = time.Unix(exp, 0)
	}
	s.seenLoaded = true
	return nil
}

// saveSeen writes the list whole and then renames it into place. The
// caller holds s.mu.
func (s *Server) saveSeen() error {
	file := s.seenFile()
	if file == "" {
		return nil
	}
	onDisk := make(map[string]int64, len(s.seen))
	for key, exp := range s.seen {
		onDisk[key] = exp.Unix()
	}
	raw, err := json.Marshal(onDisk)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}
