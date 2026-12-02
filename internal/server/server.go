// Package server is the harness service a pipeline calls at release time.
//
// A pipeline proves who it is with its CI system's workload token (OIDC).
// The service verifies the token and compares its claims with the app's
// pipeline binding in the registry. What the pipeline says about itself in
// the request counts for nothing: a run is tied to the repository, the ref
// and the commit the token names.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/juliedavila/seamline/internal/oidc"
	"github.com/juliedavila/seamline/internal/orchestrator"
)

// Server accepts scan requests from pipelines.
type Server struct {
	Orch *orchestrator.Orchestrator
	Log  *slog.Logger
	// MaxConcurrent caps runs in progress across all apps. Default 4.
	MaxConcurrent int
	// HTTP fetches issuers' signing keys. Nil means a default client.
	HTTP *http.Client

	mu        sync.Mutex
	verifiers map[string]*oidc.Verifier // by issuer + audience
	runs      map[string]*run
	busy      map[string]string // app/env -> run ID in progress
	seen      map[string]time.Time
	base      context.Context
}

type run struct {
	app    string
	done   chan struct{}
	record orchestrator.Record
}

// Request is the body of POST /v1/runs.
type Request struct {
	App     string `json:"app"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Env     string `json:"env"`
	Profile string `json:"profile,omitempty"`
	// OpenAPI is the app's OpenAPI document, as text, from the repository
	// at the released commit.
	OpenAPI string `json:"openapi,omitempty"`
}

// Status is the body of every answer about a run.
type Status struct {
	RunID string `json:"run_id"`
	// State is "running" or "finished".
	State  string               `json:"state"`
	Record *orchestrator.Record `json:"record,omitempty"`
}

type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func (s *Server) init() {
	if s.verifiers == nil {
		s.verifiers, s.runs, s.busy, s.seen = map[string]*oidc.Verifier{}, map[string]*run{}, map[string]string{}, map[string]time.Time{}
		s.base = context.Background()
		if s.Log == nil {
			s.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		if s.MaxConcurrent <= 0 {
			s.MaxConcurrent = 4
		}
	}
}

// ServeHTTP routes the service's three endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.init()
	s.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/runs":
		s.submit(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/runs/"):
		s.status(w, r, strings.TrimPrefix(r.URL.Path, "/v1/runs/"))
	default:
		http.NotFound(w, r)
	}
}

// authorize verifies the caller's workload token against the app's pipeline
// binding and returns the token's claims.
func (s *Server) authorize(r *http.Request, appName string) (map[string]any, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return nil, &httpError{http.StatusUnauthorized, "a workload token is required"}
	}
	app, known := s.Orch.Registry.Apps[appName]
	if !known || app.Pipeline == nil {
		// The same answer for an unknown app and an unbound one, so the
		// service does not reveal which apps exist.
		return nil, &httpError{http.StatusForbidden, "this pipeline may not request scans of that app"}
	}
	b := app.Pipeline
	s.mu.Lock()
	key := b.Issuer + "\x00" + b.Audience
	v := s.verifiers[key]
	if v == nil {
		v = &oidc.Verifier{Issuer: b.Issuer, Audience: b.Audience, HTTP: s.HTTP}
		s.verifiers[key] = v
	}
	s.mu.Unlock()
	claims, err := v.VerifyClaims(token)
	if err != nil {
		s.Log.Warn("auth", "decision", "deny", "app", appName, "reason", err.Error())
		return nil, &httpError{http.StatusUnauthorized, "the workload token was not accepted"}
	}
	claims2 := make([]string, 0, len(b.Match))
	for claim := range b.Match {
		claims2 = append(claims2, claim)
	}
	sort.Strings(claims2)
	for _, claim := range claims2 {
		got := claimString(claims[claim])
		matched := false
		for _, want := range b.Match[claim] {
			if got != "" && got == want {
				matched = true
			}
		}
		if !matched {
			s.Log.Warn("auth", "decision", "deny", "app", appName, "reason", "claim does not match the binding", "claim", claim, "value", got)
			return nil, &httpError{http.StatusForbidden, "this pipeline may not request scans of that app"}
		}
	}
	return claims, nil
}

// claimString renders a claim for comparison. Identifiers arrive as strings
// from some issuers and numbers from others.
func claimString(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case float64:
		return fmt.Sprintf("%.0f", c)
	case bool:
		return fmt.Sprintf("%t", c)
	}
	return ""
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the request must be JSON, at most 4 MB"})
		return
	}
	claims, err := s.authorize(r, req.App)
	if err != nil {
		fail(w, err)
		return
	}
	binding := s.Orch.Registry.Apps[req.App].Pipeline

	// The commit is the token's, not the request's. A pipeline cannot have
	// one commit scanned while it runs at, and ships, another.
	commitClaim := binding.CommitClaim
	if commitClaim == "" {
		commitClaim = "sha"
	}
	tokenCommit := claimString(claims[commitClaim])
	if tokenCommit == "" || req.Commit != tokenCommit {
		fail(w, &httpError{http.StatusForbidden, "the commit in the request is not the commit this pipeline is running at"})
		return
	}

	runID, err := orchestrator.NewRunID()
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	now := time.Now()
	for id, exp := range s.seen {
		if now.After(exp) {
			delete(s.seen, id)
		}
	}
	// Finished runs stay in memory for a few hours; after that their record
	// is read from disk.
	for id, rn := range s.runs {
		select {
		case <-rn.done:
			if now.Sub(rn.record.Finished) > 6*time.Hour {
				delete(s.runs, id)
			}
		default:
		}
	}
	// One token, one run: a captured token cannot be replayed to start more.
	jti := claimString(claims["jti"])
	if jti == "" {
		jti = claimString(claims["iat"]) + "/" + tokenCommit + "/" + claimString(claims["sub"])
	}
	replay := false
	if _, used := s.seen[binding.Issuer+"\x00"+jti]; used {
		replay = true
	}
	slot := req.App + "/" + req.Env
	inProgress := s.busy[slot]
	full := len(s.busy) >= s.MaxConcurrent
	if !replay && inProgress == "" && !full {
		exp := now.Add(time.Hour)
		if e, ok := claims["exp"].(float64); ok {
			exp = time.Unix(int64(e), 0).Add(time.Minute)
		}
		s.seen[binding.Issuer+"\x00"+jti] = exp
		s.busy[slot] = runID
		s.runs[runID] = &run{app: req.App, done: make(chan struct{})}
	}
	s.mu.Unlock()
	switch {
	case replay:
		fail(w, &httpError{http.StatusConflict, "this workload token has already been used to request a run"})
		return
	case inProgress != "":
		fail(w, &httpError{http.StatusConflict, "a scan of this app and environment is already running: " + inProgress})
		return
	case full:
		w.Header().Set("Retry-After", "60")
		fail(w, &httpError{http.StatusTooManyRequests, "the harness is at its limit of concurrent scans"})
		return
	}

	rel := orchestrator.Release{App: req.App, Version: req.Version, Commit: req.Commit, Env: req.Env, Profile: req.Profile,
		RunID: runID, RequestedBy: requestedBy(binding.Issuer, claims)}
	inbox := ""
	if req.OpenAPI != "" {
		dir, err := os.MkdirTemp("", "seamline-inbox-")
		if err == nil {
			inbox = dir
			rel.OpenAPIFile = filepath.Join(dir, "openapi.json")
			err = os.WriteFile(rel.OpenAPIFile, []byte(req.OpenAPI), 0o600)
		}
		if err != nil {
			s.release(runID, slot, orchestrator.Record{RunID: runID, Release: rel, Status: orchestrator.StatusError, Problem: err.Error()})
			fail(w, err)
			return
		}
	}
	s.Log.Info("run", "event", "accepted", "run", runID, "app", req.App, "env", req.Env, "commit", req.Commit, "requested_by", rel.RequestedBy)
	go func() {
		rec, err := s.Orch.Run(s.base, rel)
		if inbox != "" {
			_ = os.RemoveAll(inbox)
		}
		if err != nil {
			// The run could not start. The pipeline still gets a record,
			// and it is an error, never a pass.
			rec.RunID, rec.Status, rec.Problem = runID, orchestrator.StatusError, err.Error()
		}
		s.release(runID, slot, rec)
		s.Log.Info("run", "event", "finished", "run", runID, "status", rec.Status)
	}()
	writeJSON(w, http.StatusAccepted, Status{RunID: runID, State: "running"})
}

func (s *Server) release(runID, slot string, rec orchestrator.Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rn := s.runs[runID]; rn != nil {
		rn.record = rec
		close(rn.done)
	}
	delete(s.busy, slot)
}

// requestedBy keeps the token claims worth recording with the run.
func requestedBy(issuer string, claims map[string]any) map[string]string {
	out := map[string]string{"issuer": issuer}
	for _, k := range []string{"sub", "repository", "repository_id", "ref", "sha", "workflow_ref", "job_workflow_ref", "environment", "event_name", "run_id", "actor"} {
		if v := claimString(claims[k]); v != "" {
			out[k] = v
		}
	}
	return out
}

func (s *Server) status(w http.ResponseWriter, r *http.Request, runID string) {
	if !orchestrator.ValidRunID(runID) {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	rn := s.runs[runID]
	s.mu.Unlock()
	var rec *orchestrator.Record
	app := ""
	switch {
	case rn != nil:
		app = rn.app
		select {
		case <-rn.done:
			rec = &rn.record
		default:
		}
	default:
		// A run from before a restart: read its record from disk.
		raw, err := os.ReadFile(filepath.Join(s.Orch.OutDir, runID, "run.json"))
		var saved orchestrator.Record
		if err != nil || json.Unmarshal(raw, &saved) != nil {
			// Authorize against nothing: answer as for a run of an app the
			// caller may not see.
			fail(w, &httpError{http.StatusNotFound, "no such run"})
			return
		}
		rec, app = &saved, saved.Release.App
	}
	// Only the pipeline bound to the run's app may read it.
	if _, err := s.authorize(r, app); err != nil {
		fail(w, err)
		return
	}
	if rec == nil {
		writeJSON(w, http.StatusOK, Status{RunID: runID, State: "running"})
		return
	}
	writeJSON(w, http.StatusOK, Status{RunID: runID, State: "finished", Record: rec})
}

func fail(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		writeJSON(w, he.status, map[string]string{"error": he.msg})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the harness could not handle the request"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
