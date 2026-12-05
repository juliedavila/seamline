package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/modeltest"
	"github.com/juliedavila/seamline/internal/plugins/agent"
)

// Limits on what the model may do, and what it is told about them.

// played is a model stood in for by a Go function instead of the scripted
// model server. It plays the same scripts, keeps what it was sent, and can
// give exact token counts, which the server (it counts tokens from the size
// of the request) cannot. It also skips the proxy on the way to the model,
// which keeps these tests fast; the tests of that path use the server.
type played struct {
	replies []agent.Reply
	system  string
	history []agent.Message // as of the last time the model was asked
	calls   int
}

// plays turns a script for the model server into replies. Each reply costs
// 60 input and 40 output tokens.
func plays(steps ...modeltest.Step) *played {
	p := &played{}
	for i, step := range steps {
		reply := agent.Reply{Text: step.Text, InputTokens: 60, OutputTokens: 40}
		for j, c := range step.Calls {
			// Arguments reach the agent as decoded JSON, as from a model API.
			var input map[string]any
			raw, _ := json.Marshal(c.Input)
			_ = json.Unmarshal(raw, &input)
			reply.Calls = append(reply.Calls, agent.ToolCall{ID: fmt.Sprintf("call_%d_%d", i, j), Name: c.Name, Input: input})
		}
		p.replies = append(p.replies, reply)
	}
	return p
}

func (p *played) next(_ context.Context, system string, _ []agent.ToolDef, history []agent.Message) (agent.Reply, error) {
	p.system, p.history = system, append([]agent.Message(nil), history...)
	p.calls++
	if p.calls <= len(p.replies) {
		return p.replies[p.calls-1], nil
	}
	return agent.Reply{Text: "DONE"}, nil
}

// told is everything the harness has said to the model: its turns and the
// tool results, one per line.
func (p *played) told() string {
	var b strings.Builder
	for _, m := range p.history {
		if m.Role != "user" {
			continue
		}
		for _, r := range m.Results {
			b.WriteString(r.Content + "\n")
		}
		b.WriteString(m.Text + "\n")
	}
	return b.String()
}

// runPlayed runs the agent against a played model, with a time limit.
func (r *rig) runPlayed(p *played, limits agent.Limits) (agent.Summary, error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sum, err := agent.Run(ctx, r.kit, p.next, agent.APIAnthropic, "played", limits)
	if ferr := r.kit.Finish(sum); ferr != nil {
		r.t.Fatal(ferr)
	}
	return sum, err
}

// document replaces the API document the job names. The agent reads it when
// the run starts.
func (r *rig) document(doc string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.work, "openapi.json"), []byte(doc), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func whoami() modeltest.Step {
	return call("http_request", map[string]any{"method": "GET", "path": "/whoami", "persona": "admin"})
}

var done = modeltest.Step{Text: "DONE"}

// Claim: a run whose tokens land exactly on the limit stops there.
func TestTheModelIsStoppedWhenItsTokensReachTheLimitExactly(t *testing.T) {
	p := plays(whoami(), whoami(), whoami())
	r := newRig(t, nil, readOnly, 50)
	sum, err := r.runPlayed(p, agent.Limits{MaxTokens: 100})
	if err != nil || sum.Stopped != agent.StopTokens || !sum.Partial {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if sum.ModelCalls != 1 || p.calls != 1 || sum.Steps != 1 {
		t.Fatalf("the model was asked again after spending its tokens: %d model calls, %d steps", sum.ModelCalls, sum.Steps)
	}
}

// Claim: a run one token short of the limit goes on.
func TestTheModelGoesOnWhileItsTokensAreUnderTheLimit(t *testing.T) {
	p := plays(whoami(), whoami(), whoami())
	r := newRig(t, nil, readOnly, 50)
	sum, err := r.runPlayed(p, agent.Limits{MaxTokens: 101})
	if err != nil || sum.Stopped != agent.StopTokens || sum.ModelCalls != 2 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
}

const nudge = "Use the http_request tool to test the application"

// Claim: a model that answers without acting is nudged once, then the run fails.
func TestAModelThatNeverActsIsNudgedOnceAndNoMore(t *testing.T) {
	p := plays(modeltest.Step{Text: "No."}, modeltest.Step{Text: "Still no."}, modeltest.Step{Text: "No again."}, modeltest.Step{Text: "Never."})
	r := newRig(t, nil, readOnly, 50)
	sum, err := r.runPlayed(p, agent.Limits{})
	if err == nil || sum.Stopped != agent.StopNoAction || !sum.Partial || sum.Problem != "the model never used a tool" {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if sum.ModelCalls != 2 {
		t.Fatalf("the model was asked %d times; one nudge means two", sum.ModelCalls)
	}
	if n := strings.Count(p.told(), nudge); n != 1 {
		t.Fatalf("the nudge was sent %d times", n)
	}
}

const pressed = "You have not yet sent a request to these operations"

// Claim: a model that touched every documented operation is not asked to test more.
func TestAModelThatCoveredEveryOperationIsNotPressed(t *testing.T) {
	p := plays(whoami(), done, whoami())
	r := newRig(t, nil, readOnly, 50)
	r.document(`{"openapi":"3.0.3","paths":{"/whoami":{"get":{"security":[{"bearer":[]}],"x-seamline-allowed-personas":["*"]}}}}`)
	sum, err := r.runPlayed(p, agent.Limits{})
	if err != nil || sum.Stopped != agent.StopDone || sum.Partial || sum.Steps != 1 || sum.ModelCalls != 2 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if strings.Contains(p.told(), pressed) {
		t.Fatal("the model was pressed with nothing left to test")
	}
	if sum.OperationsTotal != 1 || sum.OperationsTested != 1 || len(sum.Untested) != 0 {
		t.Fatalf("coverage: %d of %d, untested %v", sum.OperationsTested, sum.OperationsTotal, sum.Untested)
	}
}

// Claim: a model with no steps left is not asked to test more.
func TestAModelWithNoStepsLeftIsNotPressed(t *testing.T) {
	p := plays(whoami(), done, whoami())
	r := newRig(t, nil, readOnly, 50)
	sum, err := r.runPlayed(p, agent.Limits{MaxSteps: 1})
	if err != nil || sum.Stopped != agent.StopDone || sum.Steps != 1 || sum.ModelCalls != 2 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if strings.Contains(p.told(), pressed) {
		t.Fatal("the model was pressed to test more with no steps left")
	}
}

// Claim: when pressed, the model is told how many steps it really has left.
func TestAPressedModelIsToldHowManyStepsItHasLeft(t *testing.T) {
	p := plays(whoami(), done, done)
	r := newRig(t, nil, readOnly, 50)
	sum, err := r.runPlayed(p, agent.Limits{MaxSteps: 20})
	if err != nil || sum.Stopped != agent.StopDone || sum.ModelCalls != 3 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if !strings.Contains(p.told(), "You have 19 steps left.") {
		t.Fatalf("the model was not told it had 19 steps left:\n%s", p.told())
	}
}

// Claim: the instructions name the job's personas, the privileged ones, the step limit, and who may call each operation.
func TestTheInstructionsSayWhoMayCallWhat(t *testing.T) {
	p := plays()
	r := newRig(t, nil, readOnly, 50)
	_, _ = r.runPlayed(p, agent.Limits{MaxSteps: 7}) // the model never acts; only what it was told matters here
	for _, want := range []string{
		"- You have 7 steps (tool calls).",
		"Personas: customer_basic, customer_other, admin.\n",
		"Privileged personas: admin.\n",
		"- GET /admin/users: only admin\n",
		"- GET /whoami: any signed-in persona\n",
		"- GET /healthz: no sign-in required\n",
	} {
		if !strings.Contains(p.system, want) {
			t.Errorf("the instructions do not say %q:\n%s", want, p.system)
		}
	}
	if strings.Contains(p.system, "none (send requests without a session)") {
		t.Error("the instructions say there are no personas")
	}
}

// Claim: a document with no privileged personas and an undeclared operation is described as exactly that.
func TestTheInstructionsDoNotInventPrivilegeOrPermission(t *testing.T) {
	p := plays()
	r := newRig(t, nil, readOnly, 50)
	r.document(`{"openapi":"3.0.3","paths":{
		"/reports":{"get":{"security":[{"bearer":[]}]}},
		"/teams":{"get":{"security":[{"bearer":[]}],"x-seamline-allowed-personas":["customer_basic","customer_other"]}},
		"/notes":{"get":{"security":[{"bearer":[]}],"x-seamline-allowed-personas":["customer_basic"]}}}}`)
	_, _ = r.runPlayed(p, agent.Limits{})
	if strings.Contains(p.system, "Privileged personas") {
		t.Errorf("the instructions name privileged personas the document does not:\n%s", p.system)
	}
	for _, want := range []string{
		"- GET /reports: sign-in required; allowed personas not declared\n",
		"- GET /teams: only customer_basic, customer_other\n",
		"- GET /notes: only customer_basic\n",
	} {
		if !strings.Contains(p.system, want) {
			t.Errorf("the instructions do not say %q:\n%s", want, p.system)
		}
	}
}

// Claim: the summary counts what the proxy had to remove from what was sent to the model.
func TestTheSummaryCountsWhatTheProxyRemovedOnTheWayToTheModel(t *testing.T) {
	const address = "owner@mail.example.test"
	// The model's own words go back to it in the next turn. The plugin does
	// not redact them; the proxy does, and the summary must say so.
	steps := []modeltest.Step{
		{Text: "I will write to " + address, Calls: []modeltest.Call{{Name: "http_request",
			Input: map[string]any{"method": "GET", "path": "/whoami", "persona": "admin"}}}},
		done, done,
	}
	r := newRig(t, steps, readOnly, 50)
	sum, err := r.run(agent.APIAnthropic, agent.Limits{})
	if err != nil || sum.Stopped != agent.StopDone {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if strings.Contains(r.model.Seen(), address) {
		t.Fatal("the address reached the model API")
	}
	if sum.ProxyRedactions < 1 {
		t.Fatalf("the proxy removed the address but the summary counts %d redactions", sum.ProxyRedactions)
	}
	if s, _ := r.proxy.Stats("agent-job"); s.ServiceRedactions != sum.ProxyRedactions {
		t.Fatalf("proxy counted %d redactions, summary %d", s.ServiceRedactions, sum.ProxyRedactions)
	}
}
