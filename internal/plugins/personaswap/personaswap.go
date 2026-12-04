// Package personaswap finds authorization flaws by replaying one persona's
// request as another. It needs no credentials: it names personas and the
// scope proxy attaches the sessions.
//
// It runs these checks over the operations in an OpenAPI document:
//
//   - cross-owner-read: a resource that only one persona lists is requested
//     by another persona. Getting the same response back is a broken
//     object-level authorization flaw. Resources nested under others, such
//     as /projects/{projectId}/notes/{noteId}, are found by listing each
//     parent collection in turn.
//   - function-level-access: an operation marked with
//     x-seamline-allowed-personas is requested by a persona not on the list.
//   - cross-owner-write: a write (PUT, PATCH, POST or DELETE) to a resource
//     that only one persona lists is sent by another persona.
//
// Writes change the target, so they are off unless two things are true: the
// plugin is started with SEAMLINE_PERSONA_SWAP_WRITES=1, and the job's
// ticket allows the method. A write is only ever sent as the persona that
// should be refused, never as the owner, with an empty body, and DELETE
// operations go last. If the app refuses, nothing changes. If it does not,
// the change is the finding.
//
// Authorization intent has to come from somewhere. Ownership is inferred
// from what each persona's collection returns. Role intent is declared in
// the OpenAPI document with two extensions:
//
//	x-seamline-allowed-personas     on an operation: only these may call it
//	                                (["*"] means any persona in the job)
//	x-seamline-privileged-personas  at the root: may read other owners' data
//	x-seamline-owner-field          at the root: the field of a resource that
//	                                names its owner; only the owner and
//	                                privileged personas may write to it
//
// Many apps let every caller list every resource and restrict only writes.
// Listings then say nothing about ownership, and the owner field does: the
// harness's registry says who each persona is to the app, and a resource
// whose owner field names a persona belongs to that persona.
//
// The document is read from a file the harness supplies from the repository
// at the released commit. It is never fetched from the running app, which is
// not a trusted source for what it is supposed to allow. An authenticated
// operation with no declaration is reported as undeclared, so missing intent
// shows up as a coverage gap and not as silence.
package personaswap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/juliedavila/seamline/internal/intent"
	"github.com/juliedavila/seamline/internal/pluginkit"
)

// Info identifies this plugin in its findings.
var Info = pluginkit.Plugin{Name: "persona-swap", Version: "0.3.0"}

// WritesEnv turns on the checks that send writes as another persona.
const WritesEnv = "SEAMLINE_PERSONA_SWAP_WRITES"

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
	Plugin   string   `json:"plugin"`
	Requests int64    `json:"requests"`
	Findings int      `json:"findings"`
	Tested   []string `json:"operations_tested"`
	// NoSession lists the reads that were requested with nobody signed in.
	// It is kept apart from operations_tested, which counts the checks of
	// who may do what: an app can pass every one of these and still have
	// had none of its authorization tested.
	NoSession            []string         `json:"operations_requested_without_session"`
	Skipped              []Skip           `json:"operations_skipped"`
	Undeclared           []string         `json:"operations_undeclared"`
	IntentDeclared       int              `json:"intent_declared"`
	IntentTotal          int              `json:"intent_total"`
	IntentDocumentSHA256 string           `json:"intent_document_sha256"`
	AuthenticatedPersona map[string]int64 `json:"authenticated_responses_by_persona"`
	// WritesEnabled says whether write operations were sent as another persona.
	WritesEnabled bool `json:"writes_enabled"`
	Partial       bool `json:"partial"`
}

type operation struct {
	method  string
	path    string
	allowed []string // x-seamline-allowed-personas; nil when not declared
	public  bool     // the document requires no authentication for it
}

// anyPersona reports a ["*"] declaration: every persona may call it.
func (o operation) anyPersona() bool {
	for _, p := range o.allowed {
		if p == intent.Any {
			return true
		}
	}
	return false
}

func (o operation) name() string { return o.method + " " + o.path }

// mayCall says whether the document lets the persona call the operation at
// all. With no declaration, or "*", everyone may.
func (o operation) mayCall(persona string) bool {
	if o.allowed == nil || o.anyPersona() {
		return true
	}
	for _, p := range o.allowed {
		if p == persona {
			return true
		}
	}
	return false
}

type runner struct {
	k          *pluginkit.Kit
	ctx        context.Context
	privileged map[string]bool
	ownerField string            // the document's x-seamline-owner-field
	personaOf  map[string]string // identity in an owner field -> persona
	writes     bool
	lists      map[string]bool                // GET path templates in the document
	cache      map[string]*pluginkit.Response // GET answers, by persona and path
	sum        Summary
}

// Run executes the plugin. A non-nil error means the run failed; a Summary
// with Partial set means the budget ran out before every check finished.
func Run(ctx context.Context, k *pluginkit.Kit) (Summary, error) {
	r := &runner{k: k, ctx: ctx, privileged: map[string]bool{}, lists: map[string]bool{}, cache: map[string]*pluginkit.Response{},
		sum: Summary{Plugin: Info.Name, Tested: []string{}, Skipped: []Skip{}, Undeclared: []string{}, AuthenticatedPersona: map[string]int64{}}}
	for _, p := range k.Job.Personas {
		r.sum.AuthenticatedPersona[p] = 0
	}

	doc, err := r.loadIntent()
	if err != nil {
		return r.finish(), err
	}
	for _, p := range doc.Privileged {
		r.privileged[p] = true
	}
	r.ownerField = doc.OwnerField
	r.personaOf = map[string]string{}
	for persona, identity := range k.Job.PersonaIdentities {
		r.personaOf[identity] = persona
	}
	r.writes = os.Getenv(WritesEnv) == "1"
	r.sum.WritesEnabled = r.writes
	ops := operations(doc)
	for _, op := range ops {
		if op.method == "GET" {
			r.lists[op.path] = true
		}
		// Intent coverage: of the operations that need authentication, how
		// many say who may call them.
		if op.public {
			continue
		}
		r.sum.IntentTotal++
		if op.allowed != nil {
			r.sum.IntentDeclared++
		} else {
			r.sum.Undeclared = append(r.sum.Undeclared, op.name())
		}
	}

	err = r.checkAll(ops)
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

// loadIntent reads the declared intent with the same reader the gate uses,
// so the plugin and the gate cannot judge one declaration differently.
func (r *runner) loadIntent() (intent.Document, error) {
	src := r.k.Job.Target.OpenAPI
	if src == "" {
		return intent.Document{}, errors.New("this plugin needs target.openapi in the job")
	}
	if strings.Contains(src, "://") {
		return intent.Document{}, errors.New("target.openapi must be a file from the repository at the released commit, not a URL: the running app is not a trusted source for its own authorization intent")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return intent.Document{}, fmt.Errorf("read OpenAPI document: %w", err)
	}
	doc, err := intent.Parse(raw)
	r.sum.IntentDocumentSHA256 = doc.SHA256
	return doc, err
}

// operations lists the document's operations in the order they are checked:
// every read first, then writes, then deletes, each group in path order. A
// write that gets through changes what a later read would see, and a delete
// removes it, so they go last.
func operations(doc intent.Document) []operation {
	var ops []operation
	for name, declared := range doc.Operations {
		method, path, _ := strings.Cut(name, " ")
		op := operation{method: method, path: path, public: !declared.Authenticated}
		if declared.Declared {
			// Declared with nobody on the list is still a declaration.
			op.allowed = append([]string{}, declared.Allowed...)
		}
		ops = append(ops, op)
	}
	rank := func(m string) int {
		switch m {
		case "GET":
			return 0
		case "DELETE":
			return 2
		}
		return 1
	}
	sort.Slice(ops, func(i, j int) bool {
		if a, b := rank(ops[i].method), rank(ops[j].method); a != b {
			return a < b
		}
		if ops[i].path != ops[j].path {
			return ops[i].path < ops[j].path
		}
		return ops[i].method < ops[j].method
	})
	return ops
}

// testable says whether the plugin has a check for the method at all.
func testable(method string) bool {
	switch method {
	case "GET", "PUT", "PATCH", "POST", "DELETE":
		return true
	}
	return false
}

func (r *runner) checkAll(ops []operation) error {
	for _, op := range ops {
		if !testable(op.method) {
			r.skip(op, "this method is not tested")
			continue
		}
		if op.method != "GET" && !r.writes {
			r.skip(op, "writes are not sent unless the plugin is started with "+WritesEnv+"=1")
			continue
		}
		if err := r.noSession(op); err != nil {
			return err
		}
		declared := op.allowed != nil && !op.anyPersona()
		params := pathParams(op.path)
		switch {
		case len(params) == 0 && declared:
			if err := r.functionLevel(op, op.path); err != nil {
				return err
			}
		case len(params) > 0:
			if err := r.withResources(op, declared); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *runner) skip(op operation, reason string) {
	r.sum.Skipped = append(r.sum.Skipped, Skip{Operation: op.name(), Reason: reason})
}
