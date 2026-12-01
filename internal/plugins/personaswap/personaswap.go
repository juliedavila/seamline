// Package personaswap finds authorization flaws by replaying one persona's
// request as another. It needs no credentials: it names personas and the
// scope proxy attaches the sessions.
//
// It runs two read-only checks over the GET operations in an OpenAPI
// document:
//
//   - cross-owner-read: a resource that only one persona lists is requested
//     by another persona. Getting the same response back is a broken
//     object-level authorization flaw.
//   - function-level-access: an operation marked with
//     x-seamline-allowed-personas is requested by a persona not on the list.
//
// Authorization intent has to come from somewhere. Ownership is inferred
// from what each persona's collection returns. Role intent is declared in
// the OpenAPI document with two extensions:
//
//	x-seamline-allowed-personas     on an operation: only these may call it
//	                                (["*"] means any persona in the job)
//	x-seamline-privileged-personas  at the root: may read other owners' data
//
// The document is read from a file the harness supplies from the repository
// at the released commit. It is never fetched from the running app, which is
// not a trusted source for what it is supposed to allow. An authenticated
// operation with no declaration is reported as undeclared, so missing intent
// shows up as a coverage gap and not as silence.
package personaswap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/juliedavila/seamline/internal/pluginkit"
)

// Info identifies this plugin in its findings.
var Info = pluginkit.Plugin{Name: "persona-swap", Version: "0.1.0"}

const (
	maxIDsPerPersona = 3
	evidenceBody     = 2048 // bytes of a response kept as evidence
)

// Skip records an operation the plugin could not judge, and why.
type Skip struct {
	Operation string `json:"operation"`
	Reason    string `json:"reason"`
}

// Summary is the plugin's account of its run.
type Summary struct {
	Plugin               string           `json:"plugin"`
	Requests             int64            `json:"requests"`
	Findings             int              `json:"findings"`
	Tested               []string         `json:"operations_tested"`
	Skipped              []Skip           `json:"operations_skipped"`
	Undeclared           []string         `json:"operations_undeclared"`
	IntentDeclared       int              `json:"intent_declared"`
	IntentTotal          int              `json:"intent_total"`
	IntentDocumentSHA256 string           `json:"intent_document_sha256"`
	AuthenticatedPersona map[string]int64 `json:"authenticated_responses_by_persona"`
	Partial              bool             `json:"partial"`
}

type operation struct {
	path    string
	allowed []string // x-seamline-allowed-personas; nil when not declared
	public  bool     // the document requires no authentication for it
}

// anyPersona reports a ["*"] declaration: every persona may call it.
func (o operation) anyPersona() bool {
	for _, p := range o.allowed {
		if p == "*" {
			return true
		}
	}
	return false
}

type runner struct {
	k          *pluginkit.Kit
	ctx        context.Context
	privileged map[string]bool
	sum        Summary
}

// Run executes the plugin. A non-nil error means the run failed; a Summary
// with Partial set means the budget ran out before every check finished.
func Run(ctx context.Context, k *pluginkit.Kit) (Summary, error) {
	r := &runner{k: k, ctx: ctx, privileged: map[string]bool{},
		sum: Summary{Plugin: Info.Name, Tested: []string{}, Skipped: []Skip{}, Undeclared: []string{}, AuthenticatedPersona: map[string]int64{}}}
	for _, p := range k.Job.Personas {
		r.sum.AuthenticatedPersona[p] = 0
	}

	doc, err := r.loadOpenAPI()
	if err != nil {
		return r.finish(), err
	}
	for _, p := range stringList(doc["x-seamline-privileged-personas"]) {
		r.privileged[p] = true
	}
	ops, notGET := operations(doc)
	byPath := map[string]operation{}
	for _, op := range ops {
		byPath[op.path] = op
		// Intent coverage: of the operations that need authentication, how
		// many say who may call them.
		if op.public {
			continue
		}
		r.sum.IntentTotal++
		if op.allowed != nil {
			r.sum.IntentDeclared++
		} else {
			r.sum.Undeclared = append(r.sum.Undeclared, "GET "+op.path)
		}
	}
	for _, name := range notGET {
		r.sum.Skipped = append(r.sum.Skipped, Skip{Operation: name, Reason: "only GET operations are tested"})
	}

	err = r.checkAll(ops, byPath)
	if errors.Is(err, pluginkit.ErrBudget) {
		r.sum.Partial = true
		err = nil
	}
	if err != nil {
		return r.finish(), err
	}

	// A scan that never authenticated proves nothing. Fail it.
	total := int64(0)
	for _, n := range r.sum.AuthenticatedPersona {
		total += n
	}
	if total == 0 && !r.sum.Partial {
		return r.finish(), errors.New("no persona received an authenticated response; this is a coverage failure, not a clean scan")
	}
	return r.finish(), nil
}

func (r *runner) finish() Summary {
	r.sum.Requests = r.k.Requests()
	r.sum.Findings = r.k.Findings()
	sort.Strings(r.sum.Tested)
	return r.sum
}

func (r *runner) loadOpenAPI() (map[string]any, error) {
	src := r.k.Job.Target.OpenAPI
	if src == "" {
		return nil, errors.New("this plugin needs target.openapi in the job")
	}
	if strings.Contains(src, "://") {
		return nil, errors.New("target.openapi must be a file from the repository at the released commit, not a URL: the running app is not a trusted source for its own authorization intent")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return nil, fmt.Errorf("read OpenAPI document: %w", err)
	}
	sum := sha256.Sum256(raw)
	r.sum.IntentDocumentSHA256 = hex.EncodeToString(sum[:])
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("OpenAPI document is not JSON: %w", err)
	}
	return doc, nil
}

// operations lists the GET operations in path order, and names the
// operations with other methods, which this plugin does not test.
func operations(doc map[string]any) (gets []operation, notGET []string) {
	paths, _ := doc["paths"].(map[string]any)
	for path, item := range paths {
		methods, _ := item.(map[string]any)
		for _, m := range []string{"post", "put", "patch", "delete"} {
			if _, ok := methods[m].(map[string]any); ok {
				notGET = append(notGET, strings.ToUpper(m)+" "+path)
			}
		}
		get, ok := methods["get"].(map[string]any)
		if !ok {
			continue
		}
		op := operation{path: path, public: !requiresAuth(doc, get)}
		if v, declared := get["x-seamline-allowed-personas"]; declared {
			op.allowed = stringList(v)
			if op.allowed == nil {
				op.allowed = []string{}
			}
		}
		gets = append(gets, op)
	}
	sort.Slice(gets, func(i, j int) bool { return gets[i].path < gets[j].path })
	sort.Strings(notGET)
	return gets, notGET
}

// requiresAuth applies OpenAPI's rule: an operation's own security list
// wins over the document's, and an empty list or an empty requirement means
// no authentication is needed.
func requiresAuth(doc, op map[string]any) bool {
	sec, ok := op["security"]
	if !ok {
		sec, ok = doc["security"]
	}
	list, isList := sec.([]any)
	if !ok || !isList || len(list) == 0 {
		return false
	}
	for _, req := range list {
		if m, isMap := req.(map[string]any); isMap && len(m) == 0 {
			return false // {} makes authentication optional
		}
	}
	return true
}

func (r *runner) checkAll(ops []operation, byPath map[string]operation) error {
	for _, op := range ops {
		params := pathParams(op.path)
		switch {
		case op.allowed != nil && !op.anyPersona() && len(params) == 0:
			if err := r.functionLevel(op); err != nil {
				return err
			}
		case len(params) == 1 && strings.HasSuffix(op.path, "/{"+params[0]+"}"):
			parent := strings.TrimSuffix(op.path, "/{"+params[0]+"}")
			if _, ok := byPath[parent]; !ok || len(pathParams(parent)) > 0 {
				r.skip(op, "no parameter-free parent collection to learn resource IDs from")
				continue
			}
			if err := r.crossOwner(op, parent, params[0]); err != nil {
				return err
			}
		case len(params) > 1:
			r.skip(op, "more than one path parameter is not supported yet")
		}
	}
	return nil
}

func (r *runner) skip(op operation, reason string) {
	r.sum.Skipped = append(r.sum.Skipped, Skip{Operation: "GET " + op.path, Reason: reason})
}

// get makes one request and counts authenticated answers per persona.
func (r *runner) get(persona, path string) (*pluginkit.Response, error) {
	resp, err := r.k.Get(r.ctx, persona, path)
	if err != nil {
		return nil, err
	}
	if persona != "" && resp.OK() {
		r.sum.AuthenticatedPersona[persona]++
	}
	return resp, nil
}

// functionLevel checks that personas outside the declared list are refused.
func (r *runner) functionLevel(op operation) error {
	allowed := map[string]bool{}
	for _, p := range op.allowed {
		allowed[p] = true
	}
	// First confirm the operation works for someone who should have it;
	// otherwise a refusal tells us nothing.
	reachable := false
	for _, p := range r.k.Job.Personas {
		if !allowed[p] {
			continue
		}
		resp, err := r.get(p, op.path)
		if err != nil {
			return err
		}
		if resp.OK() {
			reachable = true
			break
		}
	}
	if !reachable {
		r.skip(op, "no allowed persona in this job could reach it, so access by others cannot be judged")
		return nil
	}
	r.sum.Tested = append(r.sum.Tested, "GET "+op.path+" (function-level-access)")

	var offenders []string
	var proof *pluginkit.Response
	for _, p := range r.k.Job.Personas {
		if allowed[p] {
			continue
		}
		first, err := r.get(p, op.path)
		if err != nil {
			return err
		}
		if !first.OK() {
			continue
		}
		second, err := r.get(p, op.path) // confirm by replay
		if err != nil {
			return err
		}
		if second.OK() {
			offenders = append(offenders, p)
			if proof == nil {
				proof = second
			}
		}
	}
	if len(offenders) == 0 {
		return nil
	}
	return r.k.Report(pluginkit.Finding{
		Check:    "function-level-access",
		Title:    "Operation reachable by a persona that should not have it",
		Severity: 4,
		Weakness: "Broken function-level authorization",
		CWE:      "CWE-285",
		Method:   "GET",
		Path:     op.path,
		Description: fmt.Sprintf("GET %s is declared for personas [%s] but answered successfully for [%s].",
			op.path, strings.Join(op.allowed, ", "), strings.Join(offenders, ", ")),
		Persona:       offenders[0],
		Authenticated: true,
		Confirmed:     true,
	}, map[string][]byte{"exchange.txt": exchange(
		entry{"as " + offenders[0] + " (not allowed)", "GET " + op.path, proof},
	)})
}

// crossOwner checks that a resource only one persona lists cannot be read
// by another.
func (r *runner) crossOwner(op operation, parent, param string) error {
	// Learn which IDs each persona's own collection returns.
	owned := map[string][]string{}
	seenBy := map[string]int{}
	for _, p := range r.k.Job.Personas {
		if r.privileged[p] {
			continue
		}
		resp, err := r.get(p, parent)
		if err != nil {
			return err
		}
		if !resp.OK() {
			continue
		}
		ids := harvestIDs(resp.Body, param)
		owned[p] = ids
		for _, id := range ids {
			seenBy[id]++
		}
	}
	type target struct{ owner, id string }
	var targets []target
	for _, p := range r.k.Job.Personas {
		n := 0
		for _, id := range owned[p] {
			if seenBy[id] == 1 && n < maxIDsPerPersona { // listed by this persona only
				targets = append(targets, target{p, id})
				n++
			}
		}
	}
	if len(targets) == 0 {
		r.skip(op, "no persona lists a resource that the others do not, so there is nothing to swap")
		return nil
	}
	r.sum.Tested = append(r.sum.Tested, "GET "+op.path+" (cross-owner-read)")

	for _, t := range targets {
		concrete := parent + "/" + t.id
		baseline, err := r.get(t.owner, concrete)
		if err != nil {
			return err
		}
		if !baseline.OK() {
			continue
		}
		for _, other := range r.k.Job.Personas {
			if other == t.owner || r.privileged[other] {
				continue
			}
			first, err := r.get(other, concrete)
			if err != nil {
				return err
			}
			if !first.OK() || !bytes.Equal(first.Body, baseline.Body) {
				continue
			}
			second, err := r.get(other, concrete) // confirm by replay
			if err != nil {
				return err
			}
			if !second.OK() || !bytes.Equal(second.Body, baseline.Body) {
				continue
			}
			// One finding per operation is enough; the fingerprint is the
			// operation, not the resource.
			return r.k.Report(pluginkit.Finding{
				Check:    "cross-owner-read",
				Title:    "Resource readable by a persona that does not own it",
				Severity: 4,
				Weakness: "Broken object-level authorization",
				CWE:      "CWE-639",
				Method:   "GET",
				Path:     op.path,
				Description: fmt.Sprintf("A resource listed only by persona %s was returned unchanged to persona %s at GET %s.",
					t.owner, other, op.path),
				Parameter:     param,
				Persona:       other,
				Authenticated: true,
				Confirmed:     true,
			}, map[string][]byte{"exchange.txt": exchange(
				entry{"as " + t.owner + " (owner)", "GET " + concrete, baseline},
				entry{"as " + other + " (not the owner)", "GET " + concrete, second},
			)})
		}
	}
	return nil
}

type entry struct {
	who     string
	request string
	resp    *pluginkit.Response
}

// exchange renders requests and responses as evidence. It holds persona
// names, never credentials: the plugin has none to record.
func exchange(entries ...entry) []byte {
	var b bytes.Buffer
	for _, e := range entries {
		body := e.resp.Body
		truncated := ""
		if len(body) > evidenceBody {
			body, truncated = body[:evidenceBody], "\n[truncated]"
		}
		fmt.Fprintf(&b, "--- %s\n%s\nstatus: %d\n%s%s\n\n", e.who, e.request, e.resp.Status, bytes.TrimSpace(body), truncated)
	}
	return b.Bytes()
}

// pathParams returns the {names} in a path template.
func pathParams(path string) []string {
	var out []string
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 {
			out = append(out, seg[1:len(seg)-1])
		}
	}
	return out
}

// harvestIDs pulls resource IDs out of a collection response: a JSON array
// of objects, or an object wrapping one under a common key.
func harvestIDs(body []byte, param string) []string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	items, ok := v.([]any)
	if !ok {
		if obj, isObj := v.(map[string]any); isObj {
			for _, key := range []string{"items", "data", "results"} {
				if arr, isArr := obj[key].([]any); isArr {
					items = arr
					break
				}
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{param, "id"} {
			id := idString(obj[key])
			if id != "" && !seen[id] && !strings.ContainsAny(id, "/?#") {
				seen[id] = true
				out = append(out, id)
				break
			}
		}
	}
	return out
}

func idString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
	}
	return ""
}

func stringList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
