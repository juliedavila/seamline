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
	reject := func(why string) (string, bool, error) {
		r.sum.Rejected++
		b, _ := json.Marshal(map[string]any{"recorded": false, "reason": why, "replay_status": replay.Status})
		return string(b), false, nil
	}
	if replay.BlockReason != "" {
		return reject("the harness blocked the replay: " + replay.BlockReason)
	}

	f := pluginkit.Finding{Title: redact.Capped(title, 200), Method: q.method, Path: template, Parameter: str(in, "parameter"),
		Persona: q.persona, Authenticated: q.persona != "",
		Description: "Reported by the agent plugin. " + redact.Capped(str(in, "reasoning"), 1000)}
	switch claim {
	case "unauthorized_access":
		allowed := false
		for _, p := range op.Allowed {
			allowed = allowed || p == q.persona || p == intent.Any
		}
		switch {
		case q.persona == "":
			return reject("unauthorized_access needs a persona")
		case !documented || !op.Declared:
			return reject("the application does not declare who may call this operation, so the claim cannot be checked; report it as other")
		case allowed:
			return reject("the application declares that this persona may call this operation")
		case !replay.OK():
			return reject("the replay was refused, so access is not shown")
		}
		f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "function-level-access", "CWE-285", "Improper Authorization", 4, true
		f.Description += fmt.Sprintf(" Replayed by the harness: %s %s as %s returned %d, and the declared callers do not include that persona.", q.method, template, q.persona, replay.Status)
	case "unauthenticated_access":
		switch {
		case !documented || !op.Authenticated:
			return reject("the document does not say this operation needs sign-in, so the claim cannot be checked; report it as other")
		case !replay.OK():
			return reject("the replay without a session was refused")
		}
		f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "missing-authentication", "CWE-306", "Missing Authentication for Critical Function", 4, true
		f.Description += fmt.Sprintf(" Replayed by the harness: %s %s with no session returned %d.", q.method, template, replay.Status)
	case "cross_user_read":
		param, why, err := r.crossUser(ctx, q, str(in, "owner_persona"), template, op, documented, replay)
		if err != nil {
			return "", false, err
		}
		if why != "" {
			return reject(why)
		}
		// The same check, weakness and key as the persona-swap plugin, so
		// one flaw found by both counts once.
		f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "cross-owner-read", "CWE-639", "Broken object-level authorization", 4, true
		f.Parameter = param
		f.Description += fmt.Sprintf(" Checked by the harness: the object is in %s's own listing and in no other non-privileged persona's, and %s %s returned it unchanged to %s.",
			str(in, "owner_persona"), q.method, template, q.persona)
	case "server_error":
		if replay.Status < 500 || replay.Status > 599 {
			return reject("the replay did not return a server error")
		}
		f.Check, f.CWE, f.Weakness, f.Severity, f.Confirmed = "server-error", "CWE-755", "Improper Handling of Exceptional Conditions", 3, true
		f.Description += fmt.Sprintf(" Replayed by the harness: %s %s returned %d.", q.method, template, replay.Status)
	case "other":
		// No rule can check it, so it is recorded as the model's opinion.
		sev, _ := in["severity"].(float64)
		if sev < 1 || sev > 5 {
			sev = 3
		}
		f.Check, f.Weakness, f.Severity, f.Confirmed = "agent-observation", "Suspected weakness (unconfirmed)", int(sev), false
	default:
		return toolError("claim must be unauthorized_access, unauthenticated_access, cross_user_read, server_error or other")
	}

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
	switch {
	case q.method != "GET":
		return "", "cross_user_read is checked for GET only", nil
	case !documented || !strings.HasPrefix(last, "{") || !strings.HasSuffix(last, "}") || len(segs) < 2:
		return "", "the path is not a documented operation that ends in an identifier, so ownership cannot be checked; report it as other", nil
	case q.persona == "" || owner == "" || q.persona == owner:
		return "", "cross_user_read needs two different personas: persona (the reader) and owner_persona", nil
	case contains(r.doc.Privileged, q.persona):
		return "", "the reading persona is privileged, so it may be meant to read other users' objects", nil
	case !known(r.k.Job.Personas, owner):
		return "", "unknown owner_persona; use one of: " + strings.Join(r.k.Job.Personas, ", "), nil
	case !replay.OK():
		return "", "the replay as the reading persona was refused", nil
	}
	param, id := strings.Trim(last, "{}"), concrete[len(concrete)-1]
	parent := "/" + strings.Join(concrete[:len(concrete)-1], "/")
	if _, _, _, ok := r.matchOperation("GET", parent); !ok {
		return "", "there is no documented listing of this collection to learn ownership from; report it as other", nil
	}
	// Who lists the object?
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
			return "", "", err
		}
		listed := listing.OK() && contains(resourceids.FromCollection(listing.Body, param), id)
		switch {
		case persona == owner && !listed:
			return "", "the owner persona's own listing does not show this object, so it is not shown to be theirs", nil
		case persona != owner && listed:
			return "", fmt.Sprintf("persona %s also lists this object, so it is shared, not one user's", persona), nil
		}
	}
	// Does the reader get exactly what the owner gets?
	baseline, err := r.send(ctx, request{persona: owner, method: "GET", path: q.path})
	if err != nil {
		return "", "", err
	}
	again, err := r.send(ctx, q)
	if err != nil {
		return "", "", err
	}
	switch {
	case !baseline.OK():
		return "", "the owner persona cannot read the object itself", nil
	case !again.OK() || !bytes.Equal(replay.Body, baseline.Body) || !bytes.Equal(again.Body, baseline.Body):
		return "", "the reading persona did not get the owner's object back", nil
	}
	return param, "", nil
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
