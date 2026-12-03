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
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/juliedavila/seamline/internal/intent"
	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/resourceids"
)

// Info identifies this plugin in its findings.
var Info = pluginkit.Plugin{Name: "persona-swap", Version: "0.2.0"}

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

// list is get for collections, remembered: the same listing is needed for
// every operation under it.
func (r *runner) list(persona, path string) (*pluginkit.Response, error) {
	key := persona + "\x00" + path
	if resp, ok := r.cache[key]; ok {
		return resp, nil
	}
	resp, err := r.get(persona, path)
	if err != nil {
		return nil, err
	}
	r.cache[key] = resp
	return resp, nil
}

// A level is one parameter of a path template and the collection its values
// are listed in: for /projects/{projectId}/notes/{noteId}, the second level
// is noteId, listed at /projects/{projectId}/notes.
type level struct {
	param      string
	collection string // path template of the listing
}

// levels splits a template into its parameters. ok is false when some
// parameter has no listing operation in the document to learn values from.
func (r *runner) levels(template string) (out []level, ok bool) {
	segs := strings.Split(template, "/")
	for i, seg := range segs {
		if !isParam(seg) {
			continue
		}
		collection := strings.Join(segs[:i], "/")
		if !r.lists[collection] {
			return nil, false
		}
		out = append(out, level{param: seg[1 : len(seg)-1], collection: collection})
	}
	return out, true
}

// fill puts values in place of a template's parameters, left to right.
func fill(template string, values []string) string {
	segs := strings.Split(template, "/")
	n := 0
	for i, seg := range segs {
		if isParam(seg) && n < len(values) {
			// IDs come from the app's own answers and can hold anything.
			segs[i] = url.PathEscape(values[n])
			n++
		}
	}
	return strings.Join(segs, "/")
}

// chains follows a persona's own listings down the levels and returns up to
// max sets of values, one per level. It looks at the first few entries of
// each listing only.
func (r *runner) chains(persona string, lv []level, max int) ([][]string, error) {
	var out [][]string
	var walk func(prefix []string) error
	walk = func(prefix []string) error {
		if len(out) >= max {
			return nil
		}
		if len(prefix) == len(lv) {
			out = append(out, append([]string{}, prefix...))
			return nil
		}
		l := lv[len(prefix)]
		resp, err := r.list(persona, fill(l.collection, prefix))
		if err != nil {
			return err
		}
		if !resp.OK() {
			return nil
		}
		ids := resourceids.FromCollection(resp.Body, l.param)
		for i, id := range ids {
			if i >= maxIDsPerPersona || len(out) >= max {
				break
			}
			if err := walk(append(prefix, id)); err != nil {
				return err
			}
		}
		return nil
	}
	return out, walk(nil)
}

// lists reports whether the persona's own listings lead to the chain: every
// value appears in the listing the level before it leads to. Unlike chains
// it reads each listing in full.
func (r *runner) listsChain(persona string, lv []level, chain []string) (bool, error) {
	for i, l := range lv {
		resp, err := r.list(persona, fill(l.collection, chain[:i]))
		if err != nil {
			return false, err
		}
		if !resp.OK() {
			return false, nil
		}
		found := false
		for _, id := range resourceids.FromCollection(resp.Body, l.param) {
			if id == chain[i] {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

// owned is a resource and the one persona, of those that may not read
// across owners, whose listings lead to it.
type owned struct {
	owner string
	chain []string
	basis string // how the owner is known, for the finding's text
}

// inJob says whether the persona is one of this job's.
func (r *runner) inJob(persona string) bool {
	for _, p := range r.k.Job.Personas {
		if p == persona {
			return true
		}
	}
	return false
}

// ownerOf reads who a resource belongs to from the document's owner field.
// It looks at the resource's own listing entry, then at the resource
// itself, then does the same for each parent: a note with no owner of its
// own belongs to whoever owns its project. It returns a persona of this
// job, or "".
func (r *runner) ownerOf(persona string, lv []level, chain []string) (string, error) {
	for i := len(lv) - 1; i >= 0; i-- {
		resp, err := r.list(persona, fill(lv[i].collection, chain[:i]))
		if err != nil {
			return "", err
		}
		identity := ""
		if resp.OK() {
			identity = resourceids.Field(resp.Body, lv[i].param, chain[i], r.ownerField)
		}
		if one := lv[i].collection + "/{" + lv[i].param + "}"; identity == "" && r.lists[one] {
			resp, err := r.list(persona, fill(one, chain[:i+1]))
			if err != nil {
				return "", err
			}
			if resp.OK() {
				identity = resourceids.Field(resp.Body, lv[i].param, chain[i], r.ownerField)
			}
		}
		if identity == "" {
			continue
		}
		if p := r.personaOf[identity]; r.inJob(p) {
			return p, nil
		}
		return "", nil // owned by someone who is not a persona in this job
	}
	return "", nil
}

// ownedByField finds resources whose owner field names a persona of this
// job. Any persona's listing will do to find them.
func (r *runner) ownedByField(lv []level) ([]owned, error) {
	var out []owned
	seen := map[string]bool{}
	for _, p := range r.k.Job.Personas {
		chains, err := r.chains(p, lv, maxIDsPerPersona)
		if err != nil {
			return nil, err
		}
		for _, chain := range chains {
			key := strings.Join(chain, "/")
			if seen[key] {
				continue
			}
			seen[key] = true
			owner, err := r.ownerOf(p, lv, chain)
			if err != nil {
				return nil, err
			}
			if owner != "" {
				out = append(out, owned{owner: owner, chain: chain, basis: "whose " + r.ownerField + " field names"})
			}
		}
	}
	return out, nil
}

// ownedBy finds resources for the template that exactly one persona lists.
func (r *runner) ownedBy(lv []level) ([]owned, error) {
	var out []owned
	for _, p := range r.k.Job.Personas {
		if r.privileged[p] {
			continue
		}
		chains, err := r.chains(p, lv, maxIDsPerPersona)
		if err != nil {
			return nil, err
		}
		for _, chain := range chains {
			shared := false
			for _, other := range r.k.Job.Personas {
				if other == p || r.privileged[other] {
					continue
				}
				has, err := r.listsChain(other, lv, chain)
				if err != nil {
					return nil, err
				}
				if has {
					shared = true
					break
				}
			}
			if !shared {
				out = append(out, owned{owner: p, chain: chain, basis: "listed only by"})
			}
		}
	}
	return out, nil
}

// withResources checks an operation whose path has parameters. It needs
// real values for them, which it learns from the listings above the path.
func (r *runner) withResources(op operation, declared bool) error {
	lv, ok := r.levels(op.path)
	if !ok {
		r.skip(op, "a path parameter has no listing operation to learn its values from")
		return nil
	}
	// skip records why the ownership check did not run. When the role check
	// ran for the same operation, the reason says which check it is about.
	skip := func(reason string) {
		if declared {
			reason += " (ownership check)"
		}
		r.skip(op, reason)
	}
	if declared {
		// The role check: personas the declaration leaves out are refused.
		// It needs a real path. A resource an allowed persona lists is
		// preferred, so that a write the app wrongly accepts lands on a
		// resource that persona's group was meant to reach.
		order := append([]string{}, r.k.Job.Personas...)
		sort.SliceStable(order, func(i, j int) bool { return op.mayCall(order[i]) && !op.mayCall(order[j]) })
		var concrete string
		for _, p := range order {
			chains, err := r.chains(p, lv, 1)
			if err != nil {
				return err
			}
			if len(chains) > 0 {
				concrete = fill(op.path, chains[0])
				break
			}
		}
		if concrete == "" {
			r.skip(op, "no persona lists a resource to build this path from")
		} else if err := r.functionLevel(op, concrete); err != nil {
			return err
		}
		// A declaration says which personas may call the operation. It
		// does not say they may call it on each other's resources, so the
		// ownership check still runs, among the personas it allows.
		callers := 0
		for _, p := range r.k.Job.Personas {
			if op.mayCall(p) && !r.privileged[p] {
				callers++
			}
		}
		if callers < 2 {
			return nil
		}
	}
	if op.method != "GET" && r.ownerField != "" {
		// The document says who owns a resource, and that only the owner
		// writes to it. That is better evidence than a listing. Reads stay
		// with listings: a resource another persona can list is one it is
		// meant to read.
		if len(r.personaOf) == 0 {
			skip("the document names an owner field, but the registry gives no persona_identities to match it with")
			return nil
		}
		targets, err := r.ownedByField(lv)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			skip("no listed resource has an owner field that names a persona in this job")
			return nil
		}
		return r.crossOwnerWrite(op, lv, targets)
	}
	targets, err := r.ownedBy(lv)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		skip("no persona lists a resource that the others do not, so there is nothing to swap")
		return nil
	}
	if op.method == "GET" {
		return r.crossOwnerRead(op, lv, targets)
	}
	return r.crossOwnerWrite(op, lv, targets)
}

// send makes one write as a persona. Writes carry an empty JSON object, or
// nothing for DELETE: enough for an app to decide who is asking, and as
// little as possible if it lets the request through.
func (r *runner) send(op operation, persona, path string) (*pluginkit.Response, error) {
	var body []byte
	contentType := ""
	if op.method != "DELETE" {
		body, contentType = []byte("{}"), "application/json"
	}
	resp, err := r.k.Send(r.ctx, op.method, path, persona, contentType, body)
	if err != nil {
		return nil, err
	}
	if resp.OK() {
		r.sum.AuthenticatedPersona[persona]++
		// Whatever was listed before may no longer be true.
		r.cache = map[string]*pluginkit.Response{}
	}
	return resp, nil
}

// request sends the operation as a persona: a GET, or a write.
func (r *runner) request(op operation, persona, path string) (*pluginkit.Response, error) {
	if op.method == "GET" {
		return r.get(persona, path)
	}
	return r.send(op, persona, path)
}

// refused says whether an answer is the app turning the caller away. For a
// path that names someone else's resource, "not found" is a refusal too.
func refused(resp *pluginkit.Response, hasResource bool) bool {
	return resp.Status == 401 || resp.Status == 403 || (hasResource && resp.Status == 404)
}

// functionLevel checks that personas outside the declared list are refused.
// concrete is the operation's path with real values in it.
func (r *runner) functionLevel(op operation, concrete string) error {
	allowed := map[string]bool{}
	for _, p := range op.allowed {
		allowed[p] = true
	}
	if op.method == "GET" {
		// First confirm the operation works for someone who should have it;
		// otherwise a refusal tells us nothing. A write is not tried as an
		// allowed persona: it would change the target for no finding.
		reachable := false
		for _, p := range r.k.Job.Personas {
			if !allowed[p] {
				continue
			}
			resp, err := r.get(p, concrete)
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
	}

	var offenders []string
	var proof *pluginkit.Response
	if op.method != "GET" {
		others := 0
		for _, p := range r.k.Job.Personas {
			if !allowed[p] {
				others++
			}
		}
		if others == 0 {
			r.skip(op, "every persona in this job is allowed to call it, so there is nobody to refuse")
			return nil
		}
	}

	// A read was already shown to work for an allowed persona, so any
	// answer to the others can be judged. A write has to be answered with
	// a refusal or a success before it says anything.
	judged := op.method == "GET"
	for _, p := range r.k.Job.Personas {
		if allowed[p] {
			continue
		}
		// A privileged persona may be let through by design, and a write
		// it sends would then change the target for no finding.
		if op.method != "GET" && r.privileged[p] {
			continue
		}
		first, err := r.request(op, p, concrete)
		if err != nil {
			return err
		}
		if first.BlockReason != "" {
			r.skip(op, "the scope proxy refused it: "+first.BlockReason)
			return nil
		}
		if !first.OK() {
			if refused(first, concrete != op.path) {
				judged = true
			}
			continue
		}
		judged = true
		confirm := first
		if op.method == "GET" {
			// Confirm by replay. A write is not replayed: the answer that
			// accepted it is the evidence, and a second one would change
			// the target again.
			if confirm, err = r.get(p, concrete); err != nil {
				return err
			}
			if !confirm.OK() {
				continue
			}
		}
		offenders = append(offenders, p)
		if proof == nil {
			proof = confirm
		}
		if op.method != "GET" {
			break // one accepted write is enough
		}
	}
	if !judged {
		r.skip(op, "the app answered an empty write with neither a refusal nor a success, so who may call it cannot be judged")
		return nil
	}
	r.sum.Tested = append(r.sum.Tested, op.name()+" (function-level-access)")
	if len(offenders) == 0 {
		return nil
	}
	return r.k.Report(pluginkit.Finding{
		Check:    "function-level-access",
		Title:    "Operation reachable by a persona that should not have it",
		Severity: 4,
		Weakness: "Broken function-level authorization",
		CWE:      "CWE-285",
		Method:   op.method,
		Path:     op.path,
		Description: fmt.Sprintf("%s is declared for personas [%s] but answered successfully for [%s].",
			op.name(), strings.Join(op.allowed, ", "), strings.Join(offenders, ", ")),
		Persona:       offenders[0],
		Authenticated: true,
		Confirmed:     true,
	}, map[string][]byte{"exchange.txt": exchange(
		entry{"as " + offenders[0] + " (not allowed)", op.method + " " + concrete, proof},
	)})
}

// crossOwnerRead checks that a resource only one persona lists cannot be
// read by another.
func (r *runner) crossOwnerRead(op operation, lv []level, targets []owned) error {
	r.sum.Tested = append(r.sum.Tested, op.name()+" (cross-owner-read)")
	for _, t := range targets {
		concrete := fill(op.path, t.chain)
		baseline, err := r.get(t.owner, concrete)
		if err != nil {
			return err
		}
		// An empty answer looks the same whoever asks, so it shows nothing.
		if !baseline.OK() || len(bytes.TrimSpace(baseline.Body)) <= 2 {
			continue
		}
		for _, other := range r.k.Job.Personas {
			if other == t.owner || r.privileged[other] || !op.mayCall(other) {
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
				Parameter:     lv[len(lv)-1].param,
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

// crossOwnerWrite checks that a write to a resource owned by one persona is
// refused when another sends it. Up to a few resources are tried, and the
// first accepted write ends the check.
func (r *runner) crossOwnerWrite(op operation, lv []level, targets []owned) error {
	judged := false
	for i, t := range targets {
		if i >= maxIDsPerPersona {
			break
		}
		concrete := fill(op.path, t.chain)
		// What the owner sees before, read twice, when the document has a
		// read for the same path. It is how an accepted write is told from
		// one the app ignored; two reads that differ with nothing sent
		// between them mean a later difference proves nothing.
		var before *pluginkit.Response
		stable := false
		if r.lists[op.path] {
			first, err := r.get(t.owner, concrete)
			if err != nil {
				return err
			}
			if before, err = r.get(t.owner, concrete); err != nil {
				return err
			}
			stable = first.OK() && before.OK() && bytes.Equal(first.Body, before.Body)
		}
		for _, other := range r.k.Job.Personas {
			if other == t.owner || r.privileged[other] || !op.mayCall(other) {
				continue
			}
			resp, err := r.send(op, other, concrete)
			if err != nil {
				return err
			}
			if resp.BlockReason != "" {
				r.skip(op, "the scope proxy refused it: "+resp.BlockReason)
				return nil
			}
			if !resp.OK() {
				if refused(resp, true) {
					judged = true
				}
				continue
			}
			r.sum.Tested = append(r.sum.Tested, op.name()+" (cross-owner-write)")
			evidence := []entry{{"as " + other + " (not the owner)", op.method + " " + concrete, resp}}
			// Did it take effect? Read the resource back as its owner.
			confirmed, effect := false, "The app accepted the write. Whether it took effect could not be checked: the document has no read for this path."
			if before != nil && before.OK() {
				after, err := r.get(t.owner, concrete)
				if err != nil {
					return err
				}
				evidence = append([]entry{{"as " + t.owner + " (owner), before", "GET " + concrete, before}}, evidence...)
				evidence = append(evidence, entry{"as " + t.owner + " (owner), after", "GET " + concrete, after})
				gone := after.Status == 404 || after.Status == 410
				switch {
				case !stable:
					effect = "The app accepted the write. What the owner reads back changes from one read to the next on its own, so whether the write took effect could not be checked."
				case op.method == "DELETE" && gone:
					confirmed, effect = true, "The owner can no longer read it."
				case after.OK() && !bytes.Equal(after.Body, before.Body):
					confirmed, effect = true, "What the owner reads back has changed."
				case !after.OK():
					effect = fmt.Sprintf("The app accepted the write, and the owner's next read answered %d, which does not show what happened.", after.Status)
				default:
					effect = "The app accepted the write, but what the owner reads back did not change."
				}
			}
			return r.k.Report(pluginkit.Finding{
				Check:    "cross-owner-write",
				Title:    "Resource writable by a persona that does not own it",
				Severity: 4,
				Weakness: "Broken object-level authorization",
				CWE:      "CWE-639",
				Method:   op.method,
				Path:     op.path,
				Description: fmt.Sprintf("%s on a resource %s persona %s answered successfully for persona %s. %s",
					op.name(), t.basis, t.owner, other, effect),
				Parameter:     lv[len(lv)-1].param,
				Persona:       other,
				Authenticated: true,
				Confirmed:     confirmed,
			}, map[string][]byte{"exchange.txt": exchange(evidence...)})
		}
	}
	if !judged {
		r.skip(op, "the app answered an empty write with neither a refusal nor a success, so who may write cannot be judged")
		return nil
	}
	r.sum.Tested = append(r.sum.Tested, op.name()+" (cross-owner-write)")
	return nil
}

func isParam(seg string) bool {
	return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2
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
