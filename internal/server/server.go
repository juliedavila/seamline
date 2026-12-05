// Package server is the harness service a pipeline calls at release time.
//
// A pipeline proves who it is with its CI system's workload token (OIDC).
// The service verifies the token and compares its claims with the app's
// pipeline binding in the registry. What the pipeline says about itself in
// the request counts for nothing: a run is tied to the repository, the ref
// and the commit the token names.
//
// A pipeline whose token names no commit hands over a release ID instead,
// and the service reads the commit from the organization's release record.
// Either way the commit comes from something the pipeline does not write.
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
	"sync/atomic"
	"time"

	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/intent"
	"github.com/juliedavila/seamline/internal/oidc"
	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/releasesource"
)

// Server accepts scan requests from pipelines.
type Server struct {
	Orch *orchestrator.Orchestrator
	Log  *slog.Logger
	// MaxConcurrent caps runs in progress across all apps. Default 4.
	MaxConcurrent int
	// HTTP fetches issuers' signing keys. Nil means a default client.
	HTTP *http.Client
	// Base is the context every run lives under. Cancelling it stops the
	// runs in flight and their plugins. Nil means runs are never cancelled.
	Base context.Context

	inFlight sync.WaitGroup
	// current replaces Orch after a reload. Nil until the first one.
	current atomic.Pointer[orchestrator.Orchestrator]

	mu        sync.Mutex
	verifiers map[string]*oidc.Verifier // by issuer + audience
	runs      map[string]*run
	busy      map[string]string // app/env -> run ID in progress
	seen      map[string]time.Time
	// seenLoaded says the list of used tokens has been read from disk.
	seenLoaded bool
	base       context.Context
}

type run struct {
	app string
	// stop ends this run and no other. Calling it again does nothing.
	// It is nil until the run has started.
	stop context.CancelCauseFunc
	// asked holds a stop request that arrived before the run started.
	asked  *orchestrator.Stopped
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
	// ReleaseID is the release's ID in the release record system. Required,
	// and the only thing believed, when the app's binding takes its commit
	// from the release source; Version and Commit are then ignored.
	ReleaseID string `json:"release_id,omitempty"`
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
		s.base = s.Base
		if s.base == nil {
			s.base = context.Background()
		}
		if s.Log == nil {
			s.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
		}
		if s.MaxConcurrent <= 0 {
			s.MaxConcurrent = 4
		}
	}
}

// orch is the orchestrator a new request is served with: the one the
// service started with, or the one the last reload put in its place.
func (s *Server) orch() *orchestrator.Orchestrator {
	if o := s.current.Load(); o != nil {
		return o
	}
	return s.Orch
}

// Reload puts a new registry and runner in place for every request from
// now on. A run already in flight finishes under the registry it started
// with. Where runs and state are kept does not change.
func (s *Server) Reload(reg orchestrator.Registry, runner orchestrator.Runner) {
	next := *s.orch()
	next.Registry, next.Runner = reg, runner
	s.current.Store(&next)
}

// ServeHTTP routes the service's four endpoints.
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
		s.status(w, r, strings.TrimPrefix(r.URL.Path, "/v1/runs/"), false)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/runs/"):
		s.status(w, r, strings.TrimPrefix(r.URL.Path, "/v1/runs/"), true)
	default:
		http.NotFound(w, r)
	}
}

// authorize verifies the caller's workload token against the app's pipeline
// binding in the registry o holds, and returns the token's claims and that
// binding.
func (s *Server) authorize(r *http.Request, appName string, o *orchestrator.Orchestrator) (map[string]any, *orchestrator.Pipeline, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return nil, nil, &httpError{http.StatusUnauthorized, "a workload token is required"}
	}
	app, known := o.Registry.Apps[appName]
	if !known || app.Pipeline == nil {
		// The same answer for an unknown app and an unbound one, so the
		// service does not reveal which apps exist.
		return nil, nil, &httpError{http.StatusForbidden, "this pipeline may not request scans of that app"}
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
		return nil, nil, &httpError{http.StatusUnauthorized, "the workload token was not accepted"}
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
			return nil, nil, &httpError{http.StatusForbidden, "this pipeline may not request scans of that app"}
		}
	}
	return claims, b, nil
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

// submit answers a request for a scan. It checks the caller, settles what
// is scanned, reserves the run's place and starts the run in the background.
func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	var req Request
	// The body is read before the caller is known, because it names the
	// app the token is checked against. So it gets a deadline: a client
	// that trickles its request cannot hold a connection open.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the request must be JSON, at most 4 MB"})
		return
	}
	// One registry for the whole request, whatever is reloaded meanwhile.
	o := s.orch()
	claims, binding, err := s.authorize(r, req.App, o)
	if err != nil {
		fail(w, err)
		return
	}
	// A profile decides which plugins run. The pipeline gets the default,
	// or one the harness has listed for it, and never its own pick.
	if !binding.MayRequest(req.Profile) {
		fail(w, &httpError{http.StatusForbidden, "this pipeline may not choose that scan profile"})
		return
	}

	if err := s.resolveCommit(r.Context(), &req, binding, claims); err != nil {
		fail(w, err)
		return
	}
	openAPIFrom, err := s.settleOpenAPI(r.Context(), &req, binding)
	if err != nil {
		fail(w, err)
		return
	}
	runID, err := orchestrator.NewRunID()
	if err != nil {
		fail(w, err)
		return
	}
	slot := req.App + "/" + req.Env
	if err := s.reserve(runID, slot, req, binding, claims); err != nil {
		fail(w, err)
		return
	}

	rel := orchestrator.Release{App: req.App, Version: req.Version, Commit: req.Commit, Env: req.Env, Profile: req.Profile,
		ReleaseID: req.ReleaseID, RunID: runID, RequestedBy: requestedBy(binding.Issuer, claims), OpenAPIFrom: openAPIFrom}
	inbox, err := writeInbox(&rel, req.OpenAPI)
	if err != nil {
		s.release(runID, slot, orchestrator.Record{SpecVersion: orchestrator.SpecVersion, RunID: runID, Release: rel, Status: orchestrator.StatusError, Problem: err.Error(), Plugins: []orchestrator.PluginResult{}})
		fail(w, err)
		return
	}
	s.Log.Info("run", "event", "accepted", "run", runID, "app", req.App, "env", req.Env, "commit", req.Commit, "requested_by", rel.RequestedBy)
	runCtx, stopRun := s.runContext(runID)
	s.inFlight.Add(1)
	go s.runToEnd(runCtx, stopRun, o, rel, runID, slot, inbox)
	writeJSON(w, http.StatusAccepted, Status{RunID: runID, State: "running"})
}

// settleOpenAPI says where the run's OpenAPI document comes from. The commit
// is settled by now. Where the registry says so, the harness reads the
// document at that commit itself and ignores the pipeline's.
func (s *Server) settleOpenAPI(ctx context.Context, req *Request, binding *orchestrator.Pipeline) (string, error) {
	openAPIFrom := ""
	if req.OpenAPI != "" {
		openAPIFrom = "pipeline"
	}
	if src := binding.OpenAPISource; src != nil {
		doc, err := src.Fetch(ctx, s.HTTP, req.Commit)
		if err != nil {
			s.Log.Error("openapi", "app", req.App, "commit", req.Commit, "problem", err.Error())
			return openAPIFrom, &httpError{http.StatusBadGateway, "the OpenAPI document could not be read at that commit: " + err.Error()}
		}
		req.OpenAPI, openAPIFrom = string(doc), "harness"
	}
	return openAPIFrom, nil
}

// writeInbox puts the OpenAPI document, if there is one, in a temporary
// directory for the run to read, names the file in the release, and returns
// the directory.
func writeInbox(rel *orchestrator.Release, doc string) (string, error) {
	inbox := ""
	if doc != "" {
		dir, err := os.MkdirTemp("", "seamline-inbox-")
		if err == nil {
			inbox = dir
			rel.OpenAPIFile = filepath.Join(dir, "openapi.json")
			err = os.WriteFile(rel.OpenAPIFile, []byte(doc), 0o600)
		}
		if err != nil {
			return inbox, err
		}
	}
	return inbox, nil
}

// runContext makes the context a run lives under. The run lives under its
// own context, so it can be stopped alone. A stop asked for before the
// context existed is carried out at once.
func (s *Server) runContext(runID string) (context.Context, context.CancelCauseFunc) {
	runCtx, stopRun := context.WithCancelCause(s.base)
	s.mu.Lock()
	if rn := s.runs[runID]; rn.asked != nil {
		stopRun(rn.asked)
	} else {
		rn.stop = stopRun
	}
	s.mu.Unlock()
	return runCtx, stopRun
}

// runToEnd runs the release, removes its inbox, and gives up the run's
// place with the record the pipeline will read.
func (s *Server) runToEnd(runCtx context.Context, stopRun context.CancelCauseFunc, o *orchestrator.Orchestrator, rel orchestrator.Release, runID, slot, inbox string) {
	defer s.inFlight.Done()
	defer stopRun(nil)
	rec, err := s.runRecovered(runCtx, o, rel, runID)
	if inbox != "" {
		_ = os.RemoveAll(inbox)
	}
	if err != nil {
		// The run could not start. The pipeline still gets a record,
		// and it is an error, never a pass.
		// A decision reached before the failure goes with it.
		rec.RunID = runID
		rec.MarkError(err.Error())
	}
	s.release(runID, slot, rec)
	s.Log.Info("run", "event", "finished", "run", runID, "status", rec.Status)
}

// runRecovered runs the release and returns its record. One run that panics
// ends as an error. It does not take the service, and every other run in
// flight, down with it.
func (s *Server) runRecovered(runCtx context.Context, o *orchestrator.Orchestrator, rel orchestrator.Release, runID string) (rec orchestrator.Record, err error) {
	// What the pipeline is told if the run panics before it has a record.
	rec = orchestrator.Record{SpecVersion: orchestrator.SpecVersion, RunID: runID, Release: rel, Plugins: []orchestrator.PluginResult{}}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("the run stopped on an internal error: %v", p)
			s.Log.Error("run", "event", "panic", "run", runID, "panic", fmt.Sprint(p))
		}
	}()
	var ran orchestrator.Record
	if ran, err = o.Run(runCtx, rel); ran.SpecVersion != "" {
		rec = ran
	}
	return rec, err
}

// resolveCommit settles which commit is scanned. It is never the request's
// own word: a pipeline cannot have one commit scanned while it runs at, and
// ships, another.
func (s *Server) resolveCommit(ctx context.Context, req *Request, binding *orchestrator.Pipeline, claims map[string]any) error {
	if binding.CommitFrom == orchestrator.CommitFromReleaseSource {
		// This token names no commit, so the harness reads the release
		// record itself.
		return s.fromReleaseRecord(ctx, req, binding)
	}
	req.ReleaseID = ""
	commitClaim := binding.CommitClaim
	if commitClaim == "" {
		commitClaim = "sha"
	}
	tokenCommit := claimString(claims[commitClaim])
	if tokenCommit == "" || req.Commit != tokenCommit {
		return &httpError{http.StatusForbidden, "the commit in the request is not the commit this pipeline is running at"}
	}
	return nil
}

// reserve gives the run its place, or says why it cannot have one: the
// token was already used, the app and environment are being scanned, or the
// harness is at its limit.
func (s *Server) reserve(runID, slot string, req Request, binding *orchestrator.Pipeline, claims map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if err := s.loadSeen(); err != nil {
		// Without the list a used token could start another run.
		s.Log.Error("request", "event", "used_tokens_unreadable", "err", err.Error())
		return &httpError{http.StatusInternalServerError, "the harness cannot read its list of used tokens"}
	}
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
	// That rule needs a token minted per job. A binding that reads the
	// release record has a longer-lived token shared by many jobs, so it
	// relies on the other limits: the record decides what is scanned, and
	// one scan runs per app and environment at a time.
	jti := claimString(claims["jti"])
	if jti == "" {
		jti = claimString(claims["iat"]) + "/" + req.Commit + "/" + claimString(claims["sub"])
	}
	used := usedKey(binding.Issuer, jti)
	if _, replay := s.seen[used]; replay && binding.CommitFrom != orchestrator.CommitFromReleaseSource {
		return &httpError{http.StatusConflict, "this workload token has already been used to request a run"}
	}
	if inProgress := s.busy[slot]; inProgress != "" {
		return &httpError{http.StatusConflict, "a scan of this app and environment is already running: " + inProgress}
	}
	if len(s.busy) >= s.MaxConcurrent {
		return &httpError{http.StatusTooManyRequests, "the harness is at its limit of concurrent scans"}
	}
	exp := now.Add(time.Hour)
	if e, ok := claims["exp"].(float64); ok {
		exp = time.Unix(int64(e), 0).Add(time.Minute)
	}
	s.seen[used] = exp
	if err := s.saveSeen(); err != nil {
		delete(s.seen, used)
		s.Log.Error("request", "event", "used_tokens_unwritable", "err", err.Error())
		return &httpError{http.StatusInternalServerError, "the harness cannot record that this token was used"}
	}
	s.busy[slot] = runID
	s.runs[runID] = &run{app: req.App, done: make(chan struct{})}
	return nil
}

// fromReleaseRecord replaces what the request says about the release with
// what the release record says.
func (s *Server) fromReleaseRecord(ctx context.Context, req *Request, b *orchestrator.Pipeline) error {
	if !releasesource.ValidID(req.ReleaseID) {
		return &httpError{http.StatusBadRequest, "this app's scans are requested by release_id"}
	}
	rec, err := s.orch().Registry.ReleaseSource.Lookup(ctx, s.HTTP, req.ReleaseID)
	switch {
	case errors.Is(err, releasesource.ErrRefused):
		s.Log.Warn("release", "decision", "deny", "app", req.App, "release", req.ReleaseID, "reason", err.Error())
		return &httpError{http.StatusForbidden, "the release record does not allow this scan"}
	case err != nil:
		// Not a refusal and not a pass: the pipeline should try again.
		s.Log.Error("release", "app", req.App, "release", req.ReleaseID, "problem", err.Error())
		return &httpError{http.StatusBadGateway, "the release record could not be read"}
	}
	component := b.ReleaseComponent
	if component == "" {
		component = req.App
	}
	if rec.Component != component {
		// A release of another component: the same answer as for another
		// pipeline's app.
		s.Log.Warn("release", "decision", "deny", "app", req.App, "release", req.ReleaseID, "reason", "the release belongs to another component", "component", rec.Component)
		return &httpError{http.StatusForbidden, "this pipeline may not request scans of that app"}
	}
	// The version, like the commit, is the record's. What the pipeline sent
	// is dropped even when the record has none.
	req.Commit, req.Version = rec.Commit, rec.Version
	if req.Version == "" {
		req.Version = req.ReleaseID
	}
	return nil
}

// release records how the run ended and gives up its place.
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
	for _, k := range []string{"sub", "repository", "repository_id", "ref", "sha", "workflow_ref", "job_workflow_ref", "environment", "event_name", "run_id", "actor", "client_id", "azp"} {
		if v := claimString(claims[k]); v != "" {
			out[k] = v
		}
	}
	return out
}

// status answers a question about one run. With stop set it first ends the
// run if it is still going: the answer is then still "running", and the
// run finishes as an error within moments. Stopping a finished run changes
// nothing and returns its record.
func (s *Server) status(w http.ResponseWriter, r *http.Request, runID string, stop bool) {
	if !orchestrator.ValidRunID(runID) {
		http.NotFound(w, r)
		return
	}
	rn, rec, app, err := s.findRun(runID)
	if err != nil {
		fail(w, err)
		return
	}
	// Only the pipeline bound to the run's app may read it.
	claims, binding, err := s.authorize(r, app, s.orch())
	if err != nil {
		fail(w, err)
		return
	}
	if rec == nil {
		if stop {
			s.askToStop(rn, runID, app, requestedBy(binding.Issuer, claims))
			writeJSON(w, http.StatusAccepted, Status{RunID: runID, State: "running"})
			return
		}
		writeJSON(w, http.StatusOK, Status{RunID: runID, State: "running"})
		return
	}
	if binding.Reveal == orchestrator.RevealDecision {
		rec = decisionOnly(*rec)
	}
	writeJSON(w, http.StatusOK, Status{RunID: runID, State: "finished", Record: rec})
}

// findRun looks a run up in memory and, failing that, on disk. It returns
// the run when it is in memory, its record when it has finished, and the
// app it belongs to.
func (s *Server) findRun(runID string) (*run, *orchestrator.Record, string, error) {
	s.mu.Lock()
	rn := s.runs[runID]
	s.mu.Unlock()
	var rec *orchestrator.Record
	var app string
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
		saved, err := orchestrator.ReadRecord(filepath.Join(s.Orch.OutDir, runID, "run.json"))
		if err != nil {
			// Authorize against nothing: answer as for a run of an app the
			// caller may not see.
			return nil, nil, "", &httpError{http.StatusNotFound, "no such run"}
		}
		if saved.Status == orchestrator.StatusRunning {
			// Not in memory and never finished: the harness restarted
			// under it. It is an error, not a run still going.
			saved.MarkError(orchestrator.Interrupted)
		}
		rec, app = &saved, saved.Release.App
	}
	return rn, rec, app, nil
}

// askToStop ends a run that is still going, or notes the request for a run
// whose context does not exist yet.
func (s *Server) askToStop(rn *run, runID, app string, by map[string]string) {
	s.Log.Info("run", "event", "stop_requested", "run", runID, "app", app, "requested_by", by)
	cause := &orchestrator.Stopped{By: by["sub"]}
	s.mu.Lock()
	if rn.stop != nil {
		rn.stop(cause)
	} else if rn.asked == nil {
		rn.asked = cause
	}
	s.mu.Unlock()
}

// decisionOnly keeps what a pipeline needs to act on a run and nothing that
// describes the app's flaws: no finding, no plugin output, no reason text.
// The full record is in the harness's sinks.
func decisionOnly(rec orchestrator.Record) *orchestrator.Record {
	out := orchestrator.Record{SpecVersion: orchestrator.SpecVersion, RunID: rec.RunID, Release: rec.Release, Status: rec.Status,
		Started: rec.Started, Finished: rec.Finished, Findings: rec.Findings, Plugins: []orchestrator.PluginResult{}}
	out.Release.RequestedBy = nil
	if rec.Gate != nil {
		out.Gate = &gate.Decision{Decision: rec.Gate.Decision, Mode: rec.Gate.Mode, BlocksRelease: rec.Gate.BlocksRelease,
			Reasons: []string{}, Blocking: []gate.Flaw{}, Warnings: []gate.Flaw{},
			Suppressed: []gate.Suppressed{}, ExpiredSuppressions: []gate.Suppression{}, UntestedPlugins: []string{},
			Intent: gate.IntentResult{Baseline: "withheld", Widened: []intent.Change{}, NewOperations: []string{}, Undeclared: []string{}, Untestable: []string{}, Floor: []gate.FloorViolation{}}}
	}
	return &out
}

func fail(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		if he.status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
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

// Wait blocks until every run in flight has finished, or ctx is done. It
// reports whether they all finished.
func (s *Server) Wait(ctx context.Context) bool {
	done := make(chan struct{})
	go func() { s.inFlight.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}
