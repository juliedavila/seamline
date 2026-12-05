package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// scriptedAWS is a small stand-in for the AWS CLI that starts no task. It
// logs each call, answers run-task from run-task.json, and answers the nth
// describe-tasks from describe.n, or from describe when there is no such
// file. With neither file the call fails the way throttling does. It also
// stands in for the docker CLI: "run" exits with SCRIPTED_DOCKER_EXIT. And
// as a plugin it can "say hello" on both of its output streams.
const scriptedAWS = `#!/bin/sh
state="$SCRIPTED_AWS_STATE"
echo "$*" >> "$state/calls.log"
case "$1 $2" in
"say hello") echo "hello on stdout"; echo "hello on stderr" >&2 ;;
"run --rm") exit "${SCRIPTED_DOCKER_EXIT:-0}" ;;
"configure export-credentials")
  echo '{"AccessKeyId":"AKIDFAKE","SecretAccessKey":"fakesecret","SessionToken":"faketoken"}' ;;
"s3 cp") ;;
"ecs run-task") cat "$state/run-task.json" ;;
"ecs describe-tasks")
  n=1
  while [ -e "$state/described.$n" ]; do n=$((n + 1)); done
  : > "$state/described.$n"
  if [ -f "$state/describe.$n" ]; then cat "$state/describe.$n"
  elif [ -f "$state/describe" ]; then cat "$state/describe"
  else echo "ThrottlingException: Rate exceeded" >&2; exit 254
  fi ;;
"ecs stop-task") echo '{}' ;;
*) exit 64 ;;
esac
`

var (
	scriptedAWSOnce sync.Once
	scriptedAWSFile string
	scriptedAWSErr  error
)

// scriptedECS returns an ECS runner that talks to scriptedAWS, a job for
// it, and the directory holding the stand-in's answers and its call log.
func scriptedECS(t *testing.T, answers map[string]string) (ECSRunner, Spec, string) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "aws")
	work := filepath.Join(dir, "job", "work")
	for _, d := range []string{state, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// One copy of the stand-in serves every test: the first run of a new
	// program file is slow on some systems.
	scriptedAWSOnce.Do(func() {
		var tmp string
		if tmp, scriptedAWSErr = os.MkdirTemp("", "seamline-scripted-aws"); scriptedAWSErr == nil {
			scriptedAWSFile = filepath.Join(tmp, "aws.sh")
			scriptedAWSErr = os.WriteFile(scriptedAWSFile, []byte(scriptedAWS), 0o755)
		}
	})
	if scriptedAWSErr != nil {
		t.Fatal(scriptedAWSErr)
	}
	aws := scriptedAWSFile
	for name, body := range answers {
		if err := os.WriteFile(filepath.Join(state, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	job := filepath.Join(dir, "job", "job.json")
	if err := os.WriteFile(job, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCRIPTED_AWS_STATE", state)
	runner := ECSRunner{Binary: aws, Poll: time.Millisecond, S3Endpoint: "http://s3.example.test",
		Config: RunnerConfig{Kind: "ecs", Region: "eu-west-1", Cluster: "seamline", Bucket: "seamline-runs"}}
	spec := Spec{JobID: "r1-fake", Plugin: Plugin{TaskDefinition: "seamline-plugin-fake"}, JobFile: job, WorkDir: work,
		ProxyURL: "http://r1-fake:ticket@proxy.example.test:8080", Timeout: 90 * time.Second}
	return runner, spec, state
}

// soon returns a context that ends after half a minute, so a runner that
// never stops waiting fails its test and does not hang it.
func soon(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// awsCalls returns the stand-in's call log, one call per line.
func awsCalls(t *testing.T, state string) string {
	t.Helper()
	calls, err := os.ReadFile(filepath.Join(state, "calls.log"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(calls)
}

const (
	oneTaskStarted = `{"tasks":[{"taskArn":"arn:aws:ecs:eu-west-1:000000000000:task/seamline/0123"}],"failures":[]}`
	taskRunning    = `{"tasks":[{"lastStatus":"RUNNING","containers":[{"name":"fetch","exitCode":0},{"name":"plugin"},{"name":"collect"}]}]}`
	fetchFailed    = `{"tasks":[{"lastStatus":"STOPPED","stoppedReason":"Essential container in task exited","containers":[{"name":"fetch","exitCode":1},{"name":"plugin"},{"name":"collect"}]}]}`
)

// Claim: an ECS plugin that did not run to an exit of its own is reported
// with exit code -1 and an error. The record never shows a code the plugin
// could have exited with.
func TestAnECSPluginThatNeverExitedIsReportedWithExitCodeMinusOne(t *testing.T) {
	for name, c := range map[string]struct {
		answers map[string]string
		change  func(*Spec)
		problem string
	}{
		"the plugin has no task definition": {nil, func(s *Spec) { s.Plugin.TaskDefinition = "" }, "no task definition"},
		// AWS answered, started nothing, and gave no reason.
		"no task was started":      {map[string]string{"run-task.json": `{"tasks":[],"failures":[]}`}, nil, "no task was started"},
		"the task could not fetch": {map[string]string{"run-task.json": oneTaskStarted, "describe": fetchFailed}, nil, "could not fetch its job file"},
	} {
		runner, spec, _ := scriptedECS(t, c.answers)
		if c.change != nil {
			c.change(&spec)
		}
		code, err := runner.Run(soon(t), spec)
		if code != -1 || err == nil || !strings.Contains(err.Error(), c.problem) {
			t.Errorf("%s: exit code %d, error %v", name, code, err)
		}
	}
}

// Claim: when AWS starts no task, the error carries the reason AWS gave.
func TestTheReasonAWSGaveForStartingNoTaskIsReported(t *testing.T) {
	runner, spec, _ := scriptedECS(t, map[string]string{"run-task.json": `{"tasks":[],"failures":[{"reason":"RESOURCE:MEMORY","detail":"none left"}]}`})
	if arn, err := runner.start(context.Background(), spec, "/no/overrides.json"); arn != "" || err == nil || !strings.HasSuffix(err.Error(), "RESOURCE:MEMORY none left") {
		t.Fatalf("task %q, error %v", arn, err)
	}
}

// Claim: the runner gives up on a task after five failed status polls in a
// row, not later, and stops the task before it does.
func TestTheECSRunnerGivesUpAfterFiveFailedPollsInARow(t *testing.T) {
	runner, _, state := scriptedECS(t, nil)
	ctx := soon(t)
	if _, err := runner.wait(ctx, ctx, "task-1", func(string, ...any) {}); err == nil {
		t.Fatal("a task that could never be described was waited for")
	}
	calls := awsCalls(t, state)
	if n := strings.Count(calls, "ecs describe-tasks"); n != maxPollFailures {
		t.Errorf("gave up after %d polls, want %d", n, maxPollFailures)
	}
	if strings.Count(calls, "ecs stop-task --cluster seamline --task task-1") != 1 {
		t.Errorf("the abandoned task was not stopped once:\n%s", calls)
	}
}

// Claim: the runner polls as often as it is told until the task stops.
func TestTheECSRunnerPollsAtItsConfiguredInterval(t *testing.T) {
	runner, _, state := scriptedECS(t, map[string]string{"describe.1": taskRunning, "describe.2": taskRunning, "describe": fetchFailed})
	ctx := soon(t)
	start := time.Now()
	final, err := runner.wait(ctx, ctx, "task-1", func(string, ...any) {})
	if err != nil || final.LastStatus != "STOPPED" {
		t.Fatalf("wait: %+v, %v", final, err)
	}
	if n := strings.Count(awsCalls(t, state), "ecs describe-tasks"); n != 3 {
		t.Errorf("%d polls, want 3", n)
	}
	// Told to wait a millisecond between polls. The default is 5 seconds,
	// and two such waits would take 10.
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("two waits of a millisecond took %s", took)
	}
}

// Claim: starting and stopping a task is not bound by the plugin's own time
// limit. When the time is already up, the task that was started is still
// stopped, and the plugin is reported as never having exited.
func TestTheECSRunnerStillStopsATaskWhoseTimeIsAlreadyUp(t *testing.T) {
	runner, spec, state := scriptedECS(t, map[string]string{"run-task.json": oneTaskStarted, "describe": taskRunning})
	spec.Timeout = 0
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, err := runner.Run(ctx, spec)
	if code != -1 || err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("exit code %d, error %v", code, err)
	}
	calls := awsCalls(t, state)
	for _, want := range []string{"ecs run-task", "ecs stop-task --cluster seamline --task arn:aws:ecs:eu-west-1:000000000000:task/seamline/0123 --reason Seamline time limit"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q call was made:\n%s", want, calls)
		}
	}
}

// Claim: the signed storage URLs a task's helpers get last for the plugin's
// time limit, the startup allowance and five minutes more, and the collect
// helper waits for the plugin for its time limit.
func TestECSStorageURLsOutliveThePluginByTenMinutes(t *testing.T) {
	runner, spec, _ := scriptedECS(t, nil)
	raw, err := runner.overrides(soon(t), spec, "jobs/r1-fake/")
	if err != nil {
		t.Fatal(err)
	}
	var ov struct {
		Containers []struct {
			Name        string
			Environment []kv
		} `json:"containerOverrides"`
	}
	if err := json.Unmarshal(raw, &ov); err != nil {
		t.Fatal(err)
	}
	urls := 0
	for _, c := range ov.Containers {
		for _, e := range c.Environment {
			if e.Name == "SEAMLINE_IO_WAIT_SECONDS" && e.Value != "90" {
				t.Errorf("the collect helper waits %s seconds, want 90", e.Value)
			}
			if !strings.HasSuffix(e.Name, "_URL") {
				continue
			}
			urls++
			u, err := url.Parse(e.Value)
			if err != nil {
				t.Fatal(err)
			}
			// 90 seconds for the plugin, 5 minutes to start, 5 minutes more.
			if got := u.Query().Get("X-Amz-Expires"); got != "690" {
				t.Errorf("%s in %s lasts %s seconds, want 690", e.Name, c.Name, got)
			}
		}
	}
	if urls != 3 {
		t.Errorf("%d signed URLs, want the job file, the proxy file and the output archive", urls)
	}
}

// Claim: an ECS plugin is told where the OpenAPI document is only when the
// release has one.
func TestAnECSPluginIsPointedAtAnOpenAPIDocumentOnlyWhenThereIsOne(t *testing.T) {
	if p := (ECSRunner{}).Paths(Spec{}); p.OpenAPI != "" || p.JobFile != "/seamline/in/job.json" || p.WorkDir != "/seamline/work" {
		t.Errorf("without a document: %+v", p)
	}
	if p := (ECSRunner{}).Paths(Spec{OpenAPI: "/src/openapi.json"}); p.OpenAPI != "/seamline/in/openapi.json" {
		t.Errorf("with a document: %+v", p)
	}
}

// Claim: a stopped task gives the plugin's exit code only when both helpers
// exited 0. Otherwise the result is exit code -1 and an error, whatever the
// plugin exited with, and a container's stated reason goes to the log.
func TestAStoppedTaskIsTrustedOnlyWhenItsHelpersSucceeded(t *testing.T) {
	code := func(n int) *int { return &n }
	task := func(fetch, plugin, collect *int) ecsTask {
		t := ecsTask{LastStatus: "STOPPED", StoppedReason: "Essential container in task exited"}
		for name, exit := range map[string]*int{ecsFetch: fetch, ecsPlugin: plugin, ecsCollect: collect} {
			t.Containers = append(t.Containers, struct {
				Name        string `json:"name"`
				ExitCode    *int   `json:"exitCode"`
				Reason      string `json:"reason"`
				ImageDigest string `json:"imageDigest"`
			}{Name: name, ExitCode: exit})
		}
		return t
	}
	quiet := func(string, ...any) {}
	for name, c := range map[string]struct {
		task    ecsTask
		want    int
		problem string
	}{
		"all three exited 0":       {task(code(0), code(0), code(0)), 0, ""},
		"the plugin stopped early": {task(code(0), code(2), code(0)), 2, ""},
		"fetch failed":             {task(code(1), code(0), code(0)), -1, "could not fetch its job file"},
		"fetch never exited":       {task(nil, code(0), code(0)), -1, "could not fetch its job file"},
		"the plugin never exited":  {task(code(0), nil, code(0)), -1, "did not run to an exit"},
		"collect failed":           {task(code(0), code(0), code(1)), -1, "could not send back the plugin's output"},
		"collect never exited":     {task(code(0), code(0), nil), -1, "could not send back the plugin's output"},
	} {
		got, err := c.task.exit(Spec{}, quiet)
		if got != c.want || (err == nil) != (c.problem == "") || (err != nil && !strings.Contains(err.Error(), c.problem)) {
			t.Errorf("%s: exit code %d, error %v", name, got, err)
		}
	}

	// Only a container that gave a reason is mentioned in the log.
	var noted []string
	stopped := task(code(0), code(0), code(0))
	for i := range stopped.Containers {
		if stopped.Containers[i].Name == ecsCollect {
			stopped.Containers[i].Reason = "OutOfMemoryError"
		}
	}
	note := func(format string, args ...any) { noted = append(noted, fmt.Sprintf(format, args...)) }
	if _, err := stopped.exit(Spec{}, note); err != nil {
		t.Fatal(err)
	}
	if len(noted) != 1 || noted[0] != "container collect: OutOfMemoryError" {
		t.Errorf("noted %q, want the collect container's reason and nothing else", noted)
	}
}
