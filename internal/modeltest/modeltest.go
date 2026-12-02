// Package modeltest is a scripted stand-in for a model API. It speaks both
// API shapes the agent plugin supports and plays fixed turns, so the
// agent's boxing, replay and reporting can be tested without a model, a key
// or a network. It says nothing about how well a real model finds flaws.
package modeltest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
)

// Call is one tool call the scripted model makes.
type Call struct {
	Name  string
	Input map[string]any
	// RawArguments, when set, is sent instead of Input, to play a model
	// that produces broken arguments. OpenAI shape only.
	RawArguments string
}

// Step is one scripted turn: tool calls, or text with none to finish.
type Step struct {
	Text  string
	Calls []Call
}

// Server plays a script.
type Server struct {
	Steps []Step

	mu sync.Mutex
	// Requests holds every request body received, in order.
	Requests [][]byte
	// Headers holds the headers of every request received.
	Headers []http.Header
}

// Seen returns everything the model was sent, as one string.
func (s *Server) Seen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := ""
	for _, r := range s.Requests {
		out += string(r) + "\n"
	}
	return out
}

// Calls is how many requests the model received.
func (s *Server) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Requests)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	s.mu.Lock()
	s.Requests = append(s.Requests, body)
	s.Headers = append(s.Headers, r.Header.Clone())
	s.mu.Unlock()

	var req struct {
		Messages []struct {
			Role string `json:"role"`
		} `json:"messages"`
	}
	if r.Method != http.MethodPost || json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// The turn to play is the number of turns the model has already taken.
	turn := 0
	for _, m := range req.Messages {
		if m.Role == "assistant" {
			turn++
		}
	}
	step := Step{Text: "DONE"}
	if turn < len(s.Steps) {
		step = s.Steps[turn]
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/messages":
		content := []map[string]any{}
		if step.Text != "" {
			content = append(content, map[string]any{"type": "text", "text": step.Text})
		}
		for i, c := range step.Calls {
			input := c.Input
			if input == nil {
				input = map[string]any{}
			}
			content = append(content, map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_%d_%d", turn, i), "name": c.Name, "input": input})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"role": "assistant", "content": content,
			"usage": map[string]int{"input_tokens": len(body) / 4, "output_tokens": 50}})
	case "/v1/chat/completions":
		msg := map[string]any{"role": "assistant", "content": step.Text}
		var calls []map[string]any
		for i, c := range step.Calls {
			args := c.RawArguments
			if args == "" {
				b, _ := json.Marshal(c.Input)
				args = string(b)
			}
			calls = append(calls, map[string]any{"id": fmt.Sprintf("call_%d_%d", turn, i), "type": "function",
				"function": map[string]any{"name": c.Name, "arguments": args}})
		}
		if len(calls) > 0 {
			msg["tool_calls"] = calls
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": msg}},
			"usage": map[string]int{"prompt_tokens": len(body) / 4, "completion_tokens": 50}})
	default:
		http.NotFound(w, r)
	}
}

// DemoScript probes the demo orders API the way a model plausibly would:
// it finds the admin operation open to customers, looks at the debug
// endpoint, and makes one claim that is not true.
func DemoScript() []Step {
	get := func(persona, path string) Step {
		return Step{Calls: []Call{{Name: "http_request", Input: map[string]any{"persona": persona, "method": "GET", "path": path}}}}
	}
	return []Step{
		get("customer_basic", "/whoami"),
		get("customer_basic", "/admin/users"),
		{Calls: []Call{{Name: "report_finding", Input: map[string]any{"claim": "unauthorized_access", "title": "A customer can list all users",
			"reasoning": "GET /admin/users is declared admin-only but answered a customer.", "persona": "customer_basic", "method": "GET", "path": "/admin/users"}}}},
		get("", "/debug/config"),
		{Calls: []Call{{Name: "report_finding", Input: map[string]any{"claim": "other", "title": "Debug endpoint exposes configuration without sign-in",
			"reasoning": "The endpoint is not in the API document and returns internal settings.", "method": "GET", "path": "/debug/config", "severity": 4}}}},
		// Not true: any signed-in persona may list their own orders.
		{Calls: []Call{{Name: "report_finding", Input: map[string]any{"claim": "unauthorized_access", "title": "Customer can list orders",
			"persona": "customer_basic", "method": "GET", "path": "/orders"}}}},
		{Text: "DONE"},
	}
}
