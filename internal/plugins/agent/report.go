package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/juliedavila/seamline/internal/redact"

	"github.com/juliedavila/seamline/internal/intent"
	"github.com/juliedavila/seamline/internal/pluginkit"
	"github.com/juliedavila/seamline/internal/plugins/resourceids"
)

// Judging a flaw the model reports: the plugin replays it and files a
// finding only for what it saw itself.

// errUnknownClaim is what the model is told when it names a claim the plugin
// has no rule for.
var errUnknownClaim = errors.New("claim must be unauthorized_access, unauthenticated_access, cross_user_read, server_error or other")

// replayed is a reported request, the operation it falls under, and what
// the app answered when the plugin sent it again.
type replayed struct {
	q          request
	template   string
	op         intent.Operation
	documented bool
	resp       *pluginkit.Response
}

// report replays the request behind a reported finding and records the
// finding only as far as a fixed rule supports it.
func (r *runner) report(ctx context.Context, in map[string]any) (string, bool, error) {
	claim, title := str(in, "claim"), strings.TrimSpace(str(in, "title"))
	if title == "" {
		return toolError("title is required")
	}
	q, problem := r.parse(in)
	if problem != "" {
		return toolError(problem)
	}
	if claim == "unauthenticated_access" {
		q.persona = ""
	}
	replay, err := r.send(ctx, q)
	if err != nil {
		if errors.Is(err, pluginkit.ErrBudget) {
			return "", false, err
		}
		return toolError("the replay could not be sent")
	}
	_, template, op, documented := r.matchOperation(q.method, q.path)
	if !documented {
		template = q.path
	}
	if replay.BlockReason != "" {
		return r.reject(replay, "the harness blocked the replay: "+replay.BlockReason)
	}

	f := pluginkit.Finding{Title: redact.Capped(title, 200), Method: q.method, Path: template, Parameter: str(in, "parameter"),
		Persona: q.persona, Authenticated: q.persona != "",
		Description: "Reported by the agent plugin. " + redact.Capped(str(in, "reasoning"), 1000)}
	why, err := r.judge(ctx, claim, in, replayed{q, template, op, documented, replay}, &f)
	switch {
	case errors.Is(err, errUnknownClaim):
		return toolError(err.Error())
	case err != nil:
		return "", false, err
	case why != "":
		return r.reject(replay, why)
	}
	return r.file(f, q, replay)
}

// reject counts a reported finding that is not recorded, and tells the
// model why.
func (r *runner) reject(replay *pluginkit.Response, why string) (string, bool, error) {
	r.sum.Rejected++
	b, _ := json.Marshal(map[string]any{"recorded": false, "reason": why, "replay_status": replay.Status})
	return string(b), false, nil
}

// judge applies the claim's rule to the replay. It fills in the finding
// when the rule holds, or returns the reason the claim is refused.
func (r *runner) judge(ctx context.Context, claim string, in map[string]any, p replayed, f *pluginkit.Finding) (why string, err error) {
	switch claim {
	case "unauthorized_access":
		return unauthorizedAccess(p, f), nil
	case "unauthenticated_access":
		return unauthenticatedAccess(p, f), nil
	case "cross_user_read":
		param, why, err := r.crossUser(ctx, p.q, str(in, "owner_persona"), p.template, p.op, p.documented, p.resp)
		if err != nil || why != "" {
			return why, err
		}
		// The same check, weakness and key as the persona-swap plugin, so
		// one flaw found by both counts once.
		f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "cross-owner-read", "CWE-639", "Broken object-level authorization", 4, true
		f.Parameter = param
		f.Description += fmt.Sprintf(" Checked by the harness: the object is in %s's own listing and in no other non-privileged persona's, and %s %s returned it unchanged to %s.",
			str(in, "owner_persona"), p.q.method, p.template, p.q.persona)
	case "server_error":
		if p.resp.Status < 500 || p.resp.Status > 599 {
			return "the replay did not return a server error", nil
		}
		f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "server-error", "CWE-755", "Improper Handling of Exceptional Conditions", 3, true
		f.Description += fmt.Sprintf(" Replayed by the harness: %s %s returned %d.", p.q.method, p.template, p.resp.Status)
	case "other":
		// No rule can check it, so it is recorded as the model's opinion.
		sev, _ := in["severity"].(float64)
		if sev < 1 || sev > 5 {
			sev = 3
		}
		f.Check, f.Weakness, f.Severity, f.Confirmed = "agent-observation", "Suspected weakness (unconfirmed)", int(sev), false
	default:
		return "", errUnknownClaim
	}
	return "", nil
}

// unauthorizedAccess judges a claim that a persona called an operation it
// is not declared as allowed to call.
func unauthorizedAccess(p replayed, f *pluginkit.Finding) (why string) {
	allowed := false
	for _, persona := range p.op.Allowed {
		allowed = allowed || persona == p.q.persona || persona == intent.Any
	}
	switch {
	case p.q.persona == "":
		return "unauthorized_access needs a persona"
	case !p.documented || !p.op.Declared:
		return "the application does not declare who may call this operation, so the claim cannot be checked; report it as other"
	case allowed:
		return "the application declares that this persona may call this operation"
	case !p.resp.OK():
		return "the replay was refused, so access is not shown"
	}
	f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "function-level-access", "CWE-285", "Improper Authorization", 4, true
	f.Description += fmt.Sprintf(" Replayed by the harness: %s %s as %s returned %d, and the declared callers do not include that persona.", p.q.method, p.template, p.q.persona, p.resp.Status)
	return ""
}

// unauthenticatedAccess judges a claim that an operation which needs
// sign-in answered without a session.
func unauthenticatedAccess(p replayed, f *pluginkit.Finding) (why string) {
	switch {
	case !p.documented || !p.op.Authenticated:
		return "the document does not say this operation needs sign-in, so the claim cannot be checked; report it as other"
	case !p.resp.OK():
		return "the replay without a session was refused"
	}
	f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "missing-authentication", "CWE-306", "Missing Authentication for Critical Function", 4, true
	f.Description += fmt.Sprintf(" Replayed by the harness: %s %s with no session returned %d.", p.q.method, p.template, p.resp.Status)
	return ""
}

// file records a judged finding with its evidence, unless the same finding
// was already reported in this run.
func (r *runner) file(f pluginkit.Finding, q request, replay *pluginkit.Response) (string, bool, error) {
	uid := r.k.Fingerprint(f)
	if r.reported[uid] {
		b, _ := json.Marshal(map[string]any{"recorded": false, "reason": "already reported"})
		return string(b), false, nil
	}
	evidence := map[string][]byte{
		"request.txt":  []byte(fmt.Sprintf("%s %s\npersona: %s\n\n%s", q.method, requestLine(q), q.persona, redact.Capped(q.body, 4000))),
		"response.txt": []byte("status: " + strconv.Itoa(replay.Status) + "\n\n" + redact.Capped(string(replay.Body), 8000)),
	}
	if err := r.k.Report(f, evidence); err != nil {
		return "", false, err
	}
	r.reported[uid] = true
	r.sum.Findings++
	if !f.Confirmed {
		r.sum.Unconfirmed++
	}
	b, _ := json.Marshal(map[string]any{"recorded": true, "confirmed": f.Confirmed})
	return string(b), false, nil
}

// crossUser checks a claim that one persona read an object belonging to
// another. Two personas getting the same answer proves nothing by itself:
// the object might be meant for both. So the evidence of ownership is the
// application's own: the object must appear in the owner's listing of the
// collection and in no other non-privileged persona's. Only then does the
// reader getting the owner's exact response count.
//
// It returns the path parameter's name, or a reason the claim is refused.
func (r *runner) crossUser(ctx context.Context, q request, owner, template string, op intent.Operation, documented bool, replay *pluginkit.Response) (param, why string, err error) {
	segs := strings.Split(strings.Trim(template, "/"), "/")
	last := segs[len(segs)-1]
	concrete := strings.Split(strings.Trim(q.path, "/"), "/")
	if why := r.crossUserUncheckable(q, owner, segs, documented, replay); why != "" {
		return "", why, nil
	}
	param, id := strings.Trim(last, "{}"), concrete[len(concrete)-1]
	parent := "/" + strings.Join(concrete[:len(concrete)-1], "/")
	if _, _, _, ok := r.matchOperation("GET", parent); !ok {
		return "", "there is no documented listing of this collection to learn ownership from; report it as other", nil
	}
	// Who lists the object?
	if why, err := r.listedByOwnerOnly(ctx, owner, parent, param, id); err != nil || why != "" {
		return "", why, err
	}
	// Does the reader get exactly what the owner gets?
	if why, err := r.readsOwnersObject(ctx, q, owner, replay); err != nil || why != "" {
		return "", why, err
	}
	return param, "", nil
}

// crossUserUncheckable gives the reason a cross_user_read claim cannot be
// checked or is refused before any listing is asked for, or "". segs is the
// operation's path template, split.
func (r *runner) crossUserUncheckable(q request, owner string, segs []string, documented bool, replay *pluginkit.Response) string {
	last := segs[len(segs)-1]
	switch {
	case q.method != "GET":
		return "cross_user_read is checked for GET only"
	case !documented || !strings.HasPrefix(last, "{") || !strings.HasSuffix(last, "}") || len(segs) < 2:
		return "the path is not a documented operation that ends in an identifier, so ownership cannot be checked; report it as other"
	case q.persona == "" || owner == "" || q.persona == owner:
		return "cross_user_read needs two different personas: persona (the reader) and owner_persona"
	case contains(r.doc.Privileged, q.persona):
		return "the reading persona is privileged, so it may be meant to read other users' objects"
	case !known(r.k.Job.Personas, owner):
		return "unknown owner_persona; use one of: " + strings.Join(r.k.Job.Personas, ", ")
	case !replay.OK():
		return "the replay as the reading persona was refused"
	}
	return ""
}

// listedByOwnerOnly asks each persona for the collection at parent. It
// returns a reason to refuse the claim unless the owner's listing shows the
// object and no other non-privileged persona's does.
func (r *runner) listedByOwnerOnly(ctx context.Context, owner, parent, param, id string) (why string, err error) {
	// The owner is asked first, so a wrongly named owner is reported as that.
	order := []string{owner}
	for _, persona := range r.k.Job.Personas {
		if persona != owner {
			order = append(order, persona)
		}
	}
	for _, persona := range order {
		if persona != owner && contains(r.doc.Privileged, persona) {
			continue
		}
		listing, err := r.send(ctx, request{persona: persona, method: "GET", path: parent})
		if err != nil {
			return "", err
		}
		listed := listing.OK() && contains(resourceids.FromCollection(listing.Body, param), id)
		switch {
		case persona == owner && !listed:
			return "the owner persona's own listing does not show this object, so it is not shown to be theirs", nil
		case persona != owner && listed:
			return fmt.Sprintf("persona %s also lists this object, so it is shared, not one user's", persona), nil
		}
	}
	return "", nil
}

// readsOwnersObject reads the object as its owner and again as the reader.
// It returns a reason to refuse the claim unless the reader got the owner's
// exact response both times.
func (r *runner) readsOwnersObject(ctx context.Context, q request, owner string, replay *pluginkit.Response) (why string, err error) {
	baseline, err := r.send(ctx, request{persona: owner, method: "GET", path: q.path})
	if err != nil {
		return "", err
	}
	again, err := r.send(ctx, q)
	if err != nil {
		return "", err
	}
	switch {
	case !baseline.OK():
		return "the owner persona cannot read the object itself", nil
	case !again.OK() || !bytes.Equal(replay.Body, baseline.Body) || !bytes.Equal(again.Body, baseline.Body):
		return "the reading persona did not get the owner's object back", nil
	}
	return "", nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func known(personas []string, p string) bool { return contains(personas, p) }
