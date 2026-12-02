package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ToolDef describes one tool to the model.
type ToolDef struct {
	Name        string
	Description string
	Schema      map[string]any // JSON Schema for the tool's input
}

// ToolCall is the model asking to use a tool.
type ToolCall struct {
	ID    string
	Name  string
	Input map[string]any
	// Malformed is set when the model's arguments were not a JSON object.
	Malformed bool
}

// ToolResult answers one ToolCall.
type ToolResult struct {
	ID      string
	Content string
	IsError bool
}

// Message is one turn. A user turn carries text or tool results; an
// assistant turn carries text and tool calls.
type Message struct {
	Role    string // "user" or "assistant"
	Text    string
	Calls   []ToolCall
	Results []ToolResult
}

// Reply is the model's next turn.
type Reply struct {
	Text         string
	Calls        []ToolCall
	InputTokens  int
	OutputTokens int
}

// Model API shapes.
const (
	APIAnthropic = "anthropic" // POST {base}/v1/messages
	APIOpenAI    = "openai"    // POST {base}/v1/chat/completions, as most gateways expose
)

// Transport sends one request to the model API and returns the status and
// body. The agent's transport goes through the scope proxy, which attaches
// the API key; nothing here ever holds one.
type Transport func(ctx context.Context, url string, headers map[string]string, body []byte) (status int, respBody []byte, err error)

// Client talks to a model through either API shape.
type Client struct {
	API       string
	BaseURL   string
	Model     string
	MaxTokens int // per reply
	Send      Transport
}

// Next asks the model for its next turn.
func (c *Client) Next(ctx context.Context, system string, tools []ToolDef, history []Message) (Reply, error) {
	var url string
	var payload any
	headers := map[string]string{"Content-Type": "application/json"}
	switch c.API {
	case APIAnthropic:
		url, payload = strings.TrimRight(c.BaseURL, "/")+"/v1/messages", c.anthropicRequest(system, tools, history)
		headers["anthropic-version"] = "2023-06-01"
	case APIOpenAI:
		url, payload = strings.TrimRight(c.BaseURL, "/")+"/v1/chat/completions", c.openaiRequest(system, tools, history)
	default:
		return Reply{}, fmt.Errorf("unknown model API %q", c.API)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Reply{}, err
	}
	status, resp, err := c.Send(ctx, url, headers, body)
	if err != nil {
		return Reply{}, fmt.Errorf("model request failed: %w", err)
	}
	if status != 200 {
		// The body may echo the prompt; say only what went wrong.
		return Reply{}, fmt.Errorf("model API answered status %d", status)
	}
	if c.API == APIAnthropic {
		return parseAnthropic(resp)
	}
	return parseOpenAI(resp)
}

func (c *Client) anthropicRequest(system string, tools []ToolDef, history []Message) map[string]any {
	var defs []map[string]any
	for _, t := range tools {
		defs = append(defs, map[string]any{"name": t.Name, "description": t.Description, "input_schema": t.Schema})
	}
	var msgs []map[string]any
	for _, m := range history {
		var content []map[string]any
		// In a turn that answers tool calls, the results come first.
		for _, r := range m.Results {
			content = append(content, map[string]any{"type": "tool_result", "tool_use_id": r.ID, "content": r.Content, "is_error": r.IsError})
		}
		if m.Text != "" {
			content = append(content, map[string]any{"type": "text", "text": m.Text})
		}
		for _, call := range m.Calls {
			input := call.Input
			if input == nil {
				input = map[string]any{}
			}
			content = append(content, map[string]any{"type": "tool_use", "id": call.ID, "name": call.Name, "input": input})
		}
		msgs = append(msgs, map[string]any{"role": m.Role, "content": content})
	}
	return map[string]any{"model": c.Model, "max_tokens": c.MaxTokens, "system": system, "tools": defs, "messages": msgs}
}

func parseAnthropic(raw []byte) (Reply, error) {
	var resp struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		Usage struct {
			Input  int `json:"input_tokens"`
			Output int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Reply{}, errors.New("model reply is not JSON")
	}
	out := Reply{InputTokens: resp.Usage.Input, OutputTokens: resp.Usage.Output}
	for _, block := range resp.Content {
		switch block.Type {
		case "text":
			out.Text += block.Text
		case "tool_use":
			call := ToolCall{ID: block.ID, Name: block.Name}
			if json.Unmarshal(block.Input, &call.Input) != nil {
				call.Malformed = true
			}
			out.Calls = append(out.Calls, call)
		}
	}
	return out, nil
}

func (c *Client) openaiRequest(system string, tools []ToolDef, history []Message) map[string]any {
	var defs []map[string]any
	for _, t := range tools {
		defs = append(defs, map[string]any{"type": "function", "function": map[string]any{
			"name": t.Name, "description": t.Description, "parameters": t.Schema}})
	}
	msgs := []map[string]any{{"role": "system", "content": system}}
	for _, m := range history {
		if len(m.Results) > 0 {
			for _, r := range m.Results {
				msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": r.ID, "content": r.Content})
			}
			if m.Text != "" {
				msgs = append(msgs, map[string]any{"role": "user", "content": m.Text})
			}
			continue
		}
		msg := map[string]any{"role": m.Role, "content": m.Text}
		var calls []map[string]any
		for _, call := range m.Calls {
			args, _ := json.Marshal(call.Input)
			if call.Input == nil {
				args = []byte("{}")
			}
			calls = append(calls, map[string]any{"id": call.ID, "type": "function",
				"function": map[string]any{"name": call.Name, "arguments": string(args)}})
		}
		if len(calls) > 0 {
			msg["tool_calls"] = calls
		}
		msgs = append(msgs, msg)
	}
	return map[string]any{"model": c.Model, "max_tokens": c.MaxTokens, "tools": defs, "messages": msgs}
}

func parseOpenAI(raw []byte) (Reply, error) {
	var resp struct {
		Choices []struct {
			Message struct {
				Content   *string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || len(resp.Choices) == 0 {
		return Reply{}, errors.New("model reply is not a chat completion")
	}
	out := Reply{InputTokens: resp.Usage.Prompt, OutputTokens: resp.Usage.Completion}
	msg := resp.Choices[0].Message
	if msg.Content != nil {
		out.Text = *msg.Content
	}
	for _, tc := range msg.ToolCalls {
		call := ToolCall{ID: tc.ID, Name: tc.Function.Name}
		// Arguments arrive as a string of JSON, which a model can get wrong.
		if json.Unmarshal([]byte(tc.Function.Arguments), &call.Input) != nil {
			call.Malformed = true
		}
		out.Calls = append(out.Calls, call)
	}
	return out, nil
}
