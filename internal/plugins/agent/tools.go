package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/juliedavila/seamline/internal/redact"

	"github.com/juliedavila/seamline/internal/intent"
	"github.com/juliedavila/seamline/internal/pluginkit"
)

// The model's tools: turning a tool call into a request through the proxy.

func str(in map[string]any, key string) string {
	s, _ := in[key].(string)
	return s
}

// request is the part of a tool call that names an HTTP request.
type request struct{ persona, method, path, query, body, contentType string }

// parse checks a request the model asked for before anything is sent.
func (r *runner) parse(in map[string]any) (request, string) {
	q := request{persona: str(in, "persona"), method: strings.ToUpper(str(in, "method")), path: str(in, "path"),
		query: strings.TrimPrefix(str(in, "query"), "?"), body: str(in, "body"), contentType: str(in, "content_type")}
	switch {
	case q.method == "":
		return q, "method is required"
	case !strings.HasPrefix(q.path, "/") || strings.HasPrefix(q.path, "//") || strings.ContainsAny(q.path, "?#\r\n \\") || strings.Contains(q.path, "://"):
		// A path only. The proxy would refuse another host anyway; this
		// keeps the request from being built at all.
		return q, "path must be a path on the application, starting with a single /"
	case strings.ContainsAny(q.query, "#\r\n "):
		return q, "query is malformed"
	}
	if q.persona != "" {
		known := false
		for _, p := range r.k.Job.Personas {
			known = known || p == q.persona
		}
		if !known {
			return q, "unknown persona; use one of: " + strings.Join(r.k.Job.Personas, ", ")
		}
	}
	if q.body != "" && q.contentType == "" {
		q.contentType = "application/json"
	}
	return q, ""
}

func (r *runner) send(ctx context.Context, q request) (*pluginkit.Response, error) {
	target := q.path
	if q.query != "" {
		target += "?" + q.query
	}
	var body []byte
	if q.body != "" {
		body = []byte(q.body)
	}
	r.sum.Requests++
	if name, _, _, ok := r.matchOperation(q.method, q.path); ok {
		r.touched[name] = true
	}
	return r.k.Send(ctx, q.method, target, q.persona, q.contentType, body)
}

func toolError(msg string) (string, bool, error) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b), true, nil
}

// execute runs one tool call and returns what the model is told.
func (r *runner) execute(ctx context.Context, call ToolCall) (string, bool, error) {
	if call.Malformed {
		return toolError("tool arguments were not a JSON object")
	}
	switch call.Name {
	case "http_request":
		q, problem := r.parse(call.Input)
		if problem != "" {
			return toolError(problem)
		}
		resp, err := r.send(ctx, q)
		if err != nil {
			if errors.Is(err, pluginkit.ErrBudget) {
				return "", false, err
			}
			return toolError("the request could not be sent")
		}
		// The application's words, as data: redacted, capped, labelled. Its
		// content type is the application's words too.
		out := map[string]any{"status": resp.Status, "content_type": redact.Capped(resp.Header.Get("Content-Type"), 200),
			"untrusted_response_body": redact.Capped(string(resp.Body), r.limits.BodyCap)}
		if resp.BlockReason != "" {
			out = map[string]any{"blocked_by_harness": resp.BlockReason}
		}
		b, _ := json.Marshal(out)
		return string(b), false, nil
	case "report_finding":
		return r.report(ctx, call.Input)
	}
	return toolError("there is no such tool; the tools are http_request and report_finding")
}

// matchOperation finds the documented operation a concrete request falls
// under, such as GET /orders/7 under "GET /orders/{id}".
func (r *runner) matchOperation(method, path string) (name, template string, op intent.Operation, ok bool) {
	want := strings.Split(strings.Trim(path, "/"), "/")
	best := -1
	for candidate, o := range r.doc.Operations {
		m, tmpl, _ := strings.Cut(candidate, " ")
		if m != method {
			continue
		}
		have := strings.Split(strings.Trim(tmpl, "/"), "/")
		if len(have) != len(want) {
			continue
		}
		literal, match := 0, true
		for i := range have {
			switch {
			case strings.HasPrefix(have[i], "{") && strings.HasSuffix(have[i], "}"):
			case have[i] == want[i]:
				literal++
			default:
				match = false
			}
		}
		// The most literal template wins: /orders/export over /orders/{id}.
		// Two equally literal templates are settled by name, so a request
		// is judged against the same operation on every run.
		if match && (literal > best || literal == best && candidate < name) {
			best, name, template, op, ok = literal, candidate, tmpl, o, true
		}
	}
	return
}

func requestLine(q request) string {
	if q.query == "" {
		return q.path
	}
	return q.path + "?" + q.query
}
