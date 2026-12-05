package agent_test

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/juliedavila/seamline/internal/plugins/agent"
)

// What the plugin puts on the wire to each model API shape, and what it
// reads back. No server: the transport is a function.

// wire sends one Next through a client whose transport keeps the request
// body and answers with reply.
func wire(t *testing.T, api, reply string, history []agent.Message) (map[string]any, agent.Reply) {
	t.Helper()
	var sent map[string]any
	c := &agent.Client{API: api, BaseURL: "http://model.example.test/", Model: "scripted", MaxTokens: 64,
		Send: func(_ context.Context, _ string, _ map[string]string, body []byte) (int, []byte, error) {
			if err := json.Unmarshal(body, &sent); err != nil {
				t.Fatalf("request body is not JSON: %v", err)
			}
			return 200, []byte(reply), nil
		}}
	got, err := c.Next(context.Background(), "system text", nil, history)
	if err != nil {
		t.Fatal(err)
	}
	return sent, got
}

func messages(t *testing.T, sent map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, m := range sent["messages"].([]any) {
		out = append(out, m.(map[string]any))
	}
	return out
}

// turns is a conversation with every shape of turn: plain text, tool calls
// with and without arguments, results with a note, and results alone.
func turns() []agent.Message {
	return []agent.Message{
		{Role: "user", Text: "Begin."},
		{Role: "assistant", Text: "Looking.", Calls: []agent.ToolCall{
			{ID: "c1", Name: "http_request", Input: map[string]any{"method": "GET", "path": "/orders"}},
			{ID: "c2", Name: "http_request"},
		}},
		{Role: "user", Text: "Steps used: 2 of 40.", Results: []agent.ToolResult{{ID: "c1", Content: `{"status":200}`}, {ID: "c2", Content: `{"error":"method is required"}`, IsError: true}}},
		{Role: "assistant", Calls: []agent.ToolCall{{ID: "c3", Name: "http_request", Input: map[string]any{"method": "GET", "path": "/whoami"}}}},
		{Role: "user", Results: []agent.ToolResult{{ID: "c3", Content: `{"status":200}`}}},
	}
}

const anthropicDone = `{"content":[{"type":"text","text":"DONE"}],"usage":{"input_tokens":3,"output_tokens":4}}`

// Claim: in the Anthropic shape, the model is shown its earlier tool calls with the arguments it gave, and an empty object when it gave none.
func TestAnthropicHistoryKeepsToolArguments(t *testing.T) {
	sent, got := wire(t, agent.APIAnthropic, anthropicDone, turns())
	if got.Text != "DONE" || got.InputTokens != 3 || got.OutputTokens != 4 {
		t.Fatalf("reply %+v", got)
	}
	content := messages(t, sent)[1]["content"].([]any)
	if len(content) != 3 {
		t.Fatalf("assistant turn %v", content)
	}
	first, second := content[1].(map[string]any), content[2].(map[string]any)
	if want := map[string]any{"method": "GET", "path": "/orders"}; !reflect.DeepEqual(first["input"], want) {
		t.Errorf("first call's arguments were sent as %v", first["input"])
	}
	if in, ok := second["input"].(map[string]any); !ok || len(in) != 0 {
		t.Errorf("a call with no arguments was sent as %v, not an empty object", second["input"])
	}
}

// Claim: in the OpenAI shape, the model is shown its earlier tool calls with the arguments it gave, and "{}" when it gave none.
func TestOpenAIHistoryKeepsToolArguments(t *testing.T) {
	sent, _ := wire(t, agent.APIOpenAI, `{"choices":[{"message":{"content":"DONE"}}]}`, turns())
	calls := messages(t, sent)[2]["tool_calls"].([]any)
	args := func(i int) string {
		return calls[i].(map[string]any)["function"].(map[string]any)["arguments"].(string)
	}
	if args(0) != `{"method":"GET","path":"/orders"}` {
		t.Errorf("first call's arguments were sent as %s", args(0))
	}
	if args(1) != `{}` {
		t.Errorf("a call with no arguments was sent as %s", args(1))
	}
}

// Claim: in the OpenAI shape, tool results are followed by the harness's note when there is one and by nothing when there is not, and only turns with tool calls carry them.
func TestOpenAIHistoryHasTheRightTurns(t *testing.T) {
	sent, _ := wire(t, agent.APIOpenAI, `{"choices":[{"message":{"content":"DONE"}}]}`, turns())
	type turn struct{ role, content string }
	var got []turn
	msgs := messages(t, sent)
	for _, m := range msgs {
		content, _ := m["content"].(string)
		got = append(got, turn{m["role"].(string), content})
	}
	want := []turn{
		{"system", "system text"},
		{"user", "Begin."},
		{"assistant", "Looking."},
		{"tool", `{"status":200}`},
		{"tool", `{"error":"method is required"}`},
		{"user", "Steps used: 2 of 40."},
		{"assistant", ""},
		{"tool", `{"status":200}`},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("turns sent:\n%v\nwant:\n%v", got, want)
	}
	for i, m := range msgs {
		_, has := m["tool_calls"]
		if should := i == 2 || i == 6; has != should {
			t.Errorf("turn %d (%s): tool_calls present is %v", i, m["role"], has)
		}
	}
}

// Claim: an OpenAI-shape reply's text is read, and a reply with no text and a tool call is read without it.
func TestOpenAIReplyTextIsRead(t *testing.T) {
	_, got := wire(t, agent.APIOpenAI, `{"choices":[{"message":{"content":"all done"}}],"usage":{"prompt_tokens":5,"completion_tokens":6}}`, nil)
	if got.Text != "all done" || len(got.Calls) != 0 || got.InputTokens != 5 || got.OutputTokens != 6 {
		t.Fatalf("reply %+v", got)
	}
	_, got = wire(t, agent.APIOpenAI, `{"choices":[{"message":{"content":null,"tool_calls":[{"id":"c1","function":{"name":"http_request","arguments":"{\"path\":\"/a\"}"}}]}}]}`, nil)
	if got.Text != "" || len(got.Calls) != 1 || got.Calls[0].Name != "http_request" || got.Calls[0].Input["path"] != "/a" || got.Calls[0].Malformed {
		t.Fatalf("reply %+v", got)
	}
}
