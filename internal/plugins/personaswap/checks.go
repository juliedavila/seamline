package personaswap

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/juliedavila/seamline/internal/pluginkit"
)

// The three checks: operations by role, reads across owners, writes across
// owners.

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
		if err := r.roleCheck(op, lv); err != nil {
			return err
		}
		// A declaration says which personas may call the operation. It
		// does not say they may call it on each other's resources, so the
		// ownership check still runs, among the personas it allows.
		if r.ordinaryCallers(op) < 2 {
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

// ordinaryCallers counts the personas that may call the operation and are
// not privileged.
func (r *runner) ordinaryCallers(op operation) int {
	callers := 0
	for _, p := range r.k.Job.Personas {
		if op.mayCall(p) && !r.privileged[p] {
			callers++
		}
	}
	return callers
}

// roleCheck runs the role check for an operation with path parameters:
// personas the declaration leaves out are refused.
func (r *runner) roleCheck(op operation, lv []level) error {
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
		return nil
	}
	return r.functionLevel(op, concrete)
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
		reachable, err := r.reachableByAllowed(concrete, allowed)
		if err != nil {
			return err
		}
		if !reachable {
			r.skip(op, "no allowed persona in this job could reach it, so access by others cannot be judged")
			return nil
		}
	}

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

	got, err := r.askAsOthers(op, concrete, allowed)
	if err != nil {
		return err
	}
	if got.blocked != "" {
		r.skip(op, "the scope proxy refused it: "+got.blocked)
		return nil
	}
	if !got.judged {
		r.skip(op, "the app answered an empty write with neither a refusal nor a success, so who may call it cannot be judged")
		return nil
	}
	r.sum.Tested = append(r.sum.Tested, op.name()+" (function-level-access)")
	if len(got.offenders) == 0 {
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
			op.name(), strings.Join(op.allowed, ", "), strings.Join(got.offenders, ", ")),
		Persona:       got.offenders[0],
		Authenticated: true,
		Confirmed:     true,
	}, map[string][]byte{"exchange.txt": exchange(
		entry{"as " + got.offenders[0] + " (not allowed)", op.method + " " + concrete, got.proof},
	)})
}

// reachableByAllowed says whether a read of the path works for at least one
// persona the declaration allows.
func (r *runner) reachableByAllowed(concrete string, allowed map[string]bool) (bool, error) {
	for _, p := range r.k.Job.Personas {
		if !allowed[p] {
			continue
		}
		resp, err := r.get(p, concrete)
		if err != nil {
			return false, err
		}
		if resp.OK() {
			return true, nil
		}
	}
	return false, nil
}

// othersAnswers is what the personas outside the declared list were told.
type othersAnswers struct {
	offenders []string            // personas the app answered successfully
	proof     *pluginkit.Response // the first offender's answer
	judged    bool                // the answers say something about who may call it
	blocked   string              // the scope proxy's reason, when it refused a request
}

// askAsOthers sends the operation as each persona the declaration leaves
// out, and collects the ones the app let through.
func (r *runner) askAsOthers(op operation, concrete string, allowed map[string]bool) (othersAnswers, error) {
	var got othersAnswers
	// A read was already shown to work for an allowed persona, so any
	// answer to the others can be judged. A write has to be answered with
	// a refusal or a success before it says anything.
	got.judged = op.method == "GET"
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
			return got, err
		}
		if first.BlockReason != "" {
			got.blocked = first.BlockReason
			return got, nil
		}
		if !first.OK() {
			if refused(first, concrete != op.path) {
				got.judged = true
			}
			continue
		}
		got.judged = true
		confirm := first
		if op.method == "GET" {
			// Confirm by replay. A write is not replayed: the answer that
			// accepted it is the evidence, and a second one would change
			// the target again.
			if confirm, err = r.get(p, concrete); err != nil {
				return got, err
			}
			if !confirm.OK() {
				continue
			}
		}
		got.offenders = append(got.offenders, p)
		if got.proof == nil {
			got.proof = confirm
		}
		if op.method != "GET" {
			break // one accepted write is enough
		}
	}
	return got, nil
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
		ended, wasRefused, err := r.writeAsOthers(op, lv, t)
		if err != nil || ended {
			return err
		}
		if wasRefused {
			judged = true
		}
	}
	if !judged {
		r.skip(op, "the app answered an empty write with neither a refusal nor a success, so who may write cannot be judged")
		return nil
	}
	r.sum.Tested = append(r.sum.Tested, op.name()+" (cross-owner-write)")
	return nil
}

// writeAsOthers sends the write to one owned resource as each persona that
// does not own it. ended says the whole check is over: the scope proxy
// refused a write, or the app accepted one and the finding was reported.
// wasRefused says the app turned at least one of the writes away.
func (r *runner) writeAsOthers(op operation, lv []level, t owned) (ended, wasRefused bool, err error) {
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
			return false, false, err
		}
		if before, err = r.get(t.owner, concrete); err != nil {
			return false, false, err
		}
		stable = first.OK() && before.OK() && bytes.Equal(first.Body, before.Body)
	}
	for _, other := range r.k.Job.Personas {
		if other == t.owner || r.privileged[other] || !op.mayCall(other) {
			continue
		}
		resp, err := r.send(op, other, concrete)
		if err != nil {
			return false, false, err
		}
		if resp.BlockReason != "" {
			r.skip(op, "the scope proxy refused it: "+resp.BlockReason)
			return true, wasRefused, nil
		}
		if !resp.OK() {
			if refused(resp, true) {
				wasRefused = true
			}
			continue
		}
		return true, wasRefused, r.reportAcceptedWrite(op, lv, t, other, resp, before, stable)
	}
	return false, wasRefused, nil
}

// reportAcceptedWrite files the finding for a write the app accepted from a
// persona that does not own the resource. before is the owner's read from
// before the write, or nil when the document has no read for the path.
func (r *runner) reportAcceptedWrite(op operation, lv []level, t owned, other string, resp, before *pluginkit.Response, stable bool) error {
	concrete := fill(op.path, t.chain)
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
		confirmed, effect = writeEffect(op, before, after, stable)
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

// writeEffect says whether the owner's reads before and after an accepted
// write show that it took effect, in words for the finding. stable is
// whether two reads before the write agreed.
func writeEffect(op operation, before, after *pluginkit.Response, stable bool) (confirmed bool, effect string) {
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
	return confirmed, effect
}

// noSession checks that a read the document says needs sign-in is refused
// when nobody is signed in. It is the regression a release most easily
// brings: an operation that lost its authentication check. Writes are not
// tried this way: an app that accepted one would be changed by nobody.
func (r *runner) noSession(op operation) error {
	if op.public || op.method != "GET" {
		return nil
	}
	concrete := op.path
	if len(pathParams(op.path)) > 0 {
		lv, ok := r.levels(op.path)
		if !ok {
			return nil // withResources records why this operation has no path
		}
		concrete = ""
		for _, p := range r.k.Job.Personas {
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
			return nil
		}
	}
	first, err := r.k.Get(r.ctx, "", concrete)
	if err != nil {
		return err
	}
	if first.BlockReason != "" {
		return nil
	}
	r.sum.NoSession = append(r.sum.NoSession, op.name())
	if !first.OK() {
		return nil
	}
	second, err := r.k.Get(r.ctx, "", concrete) // confirm by replay
	if err != nil {
		return err
	}
	return r.k.Report(pluginkit.Finding{
		Check:       "missing-authentication",
		Title:       "Operation answers without a session",
		Severity:    4,
		Weakness:    "Missing Authentication for Critical Function",
		CWE:         "CWE-306",
		Method:      op.method,
		Path:        op.path,
		Description: fmt.Sprintf("The document says %s needs sign-in. Requested with no session, it answered %d.", op.name(), first.Status),
		Confirmed:   second.OK(),
	}, map[string][]byte{"exchange.txt": exchange(entry{"with no session", "GET " + concrete, first}, entry{"with no session, again", "GET " + concrete, second})})
}
