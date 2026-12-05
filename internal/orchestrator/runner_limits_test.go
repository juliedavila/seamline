package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Claim: the docker runner reports the plugin's own exit code, and reports
// docker's own failures (125, 126 and 127) as a plugin that never ran: exit
// code -1 and an error.
func TestDockersOwnFailuresAreNotThePluginsExitCode(t *testing.T) {
	scripted, spec, _ := scriptedECS(t, nil)
	runner := DockerRunner{Network: "seamline_sandbox", Binary: scripted.Binary}
	// A pinned image, so docker is not asked which image the tag names.
	spec.Plugin = Plugin{Image: "registry.example.test/plugin@sha256:" + strings.Repeat("d", 64)}
	for exit, want := range map[int]int{0: 0, 2: 2, 124: 124, 125: -1, 126: -1, 127: -1, 128: 128} {
		t.Setenv("SCRIPTED_DOCKER_EXIT", strconv.Itoa(exit))
		code, err := runner.Run(context.Background(), spec)
		if code != want || (err != nil) != (want == -1) {
			t.Errorf("docker exited %d: exit code %d, error %v", exit, code, err)
		}
		if want == -1 && !strings.Contains(err.Error(), "docker could not start the plugin (exit "+strconv.Itoa(exit)+")") {
			t.Errorf("docker exited %d: error %v", exit, err)
		}
	}
}

// Claim: a plugin a runner could not start, or stopped, is reported with
// exit code -1 and an error, by every runner.
func TestAPluginThatNeverRanIsReportedWithExitCodeMinusOne(t *testing.T) {
	scripted, spec, state := scriptedECS(t, nil)
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	withImage, withCommand := spec, spec
	withImage.Plugin = Plugin{Image: "registry.example.test/plugin@sha256:" + strings.Repeat("d", 64)}
	withCommand.Plugin = Plugin{Command: []string{scripted.Binary, "run", "--rm"}}
	for name, c := range map[string]struct {
		runner  Runner
		ctx     context.Context
		spec    Spec
		problem string
	}{
		"exec, no command":      {ExecRunner{}, context.Background(), spec, "no command"},
		"exec, already stopped": {ExecRunner{}, stopped, withCommand, "stopped"},
		"exec, cannot start":    {ExecRunner{}, context.Background(), Spec{WorkDir: spec.WorkDir, Plugin: Plugin{Command: []string{state + "/no-such-program"}}}, "no-such-program"},
		"docker, no image":      {DockerRunner{Binary: scripted.Binary}, context.Background(), spec, "no image"},
		"docker, stopped":       {DockerRunner{Binary: scripted.Binary}, stopped, withImage, "stopped"},
	} {
		code, err := c.runner.Run(c.ctx, c.spec)
		if code != -1 || err == nil || !strings.Contains(err.Error(), c.problem) {
			t.Errorf("%s: exit code %d, error %v", name, code, err)
		}
	}
	// A plugin that ran and exited is reported with its own code. The exec
	// runner passes on nothing from the caller, so the job carries it.
	withCommand.Env = map[string]string{"SCRIPTED_DOCKER_EXIT": "3", "SCRIPTED_AWS_STATE": state}
	if code, err := (ExecRunner{}).Run(context.Background(), withCommand); code != 3 || err != nil {
		t.Errorf("exec, the plugin exited 3: exit code %d, error %v", code, err)
	}
}

// Claim: what a plugin prints is kept beside its work directory, standard
// output in stdout.log and standard error in stderr.log.
func TestAPluginsOutputIsKeptInItsLogs(t *testing.T) {
	scripted, spec, state := scriptedECS(t, nil)
	spec.Plugin = Plugin{Command: []string{scripted.Binary, "say", "hello"}}
	spec.Env = map[string]string{"SCRIPTED_AWS_STATE": state}
	if code, err := (ExecRunner{}).Run(context.Background(), spec); code != 0 || err != nil {
		t.Fatalf("exit code %d, error %v", code, err)
	}
	for name, want := range map[string]string{"stdout.log": "hello on stdout\n", "stderr.log": "hello on stderr\n"} {
		got, err := os.ReadFile(filepath.Join(filepath.Dir(spec.WorkDir), name))
		if err != nil || string(got) != want {
			t.Errorf("%s holds %q (%v), want %q", name, got, err, want)
		}
	}
	// With nowhere to keep the logs, the plugin is not started.
	spec.WorkDir = filepath.Join(state, "no-such-directory", "work")
	if code, err := (ExecRunner{}).Run(context.Background(), spec); code != -1 || err == nil {
		t.Errorf("no log directory: exit code %d, error %v", code, err)
	}
}

// Claim: a docker plugin is told where the OpenAPI document is, and has it
// mounted, only when the release has one.
func TestADockerPluginGetsAnOpenAPIDocumentOnlyWhenThereIsOne(t *testing.T) {
	runner := DockerRunner{Network: "seamline_sandbox"}
	spec := Spec{JobID: "r1-fake", Plugin: Plugin{Image: "seamline-fake"}, JobFile: "/runs/r1/fake/job.json", WorkDir: "/runs/r1/fake/work",
		ProxyURL: "http://r1-fake:slt1.secret@proxy:8080"}
	if p := runner.Paths(spec); p.OpenAPI != "" || p.JobFile != "/etc/seamline/job.json" || p.WorkDir != "/work" {
		t.Errorf("without a document: %+v", p)
	}
	if args := strings.Join(runner.Args(spec), " "); strings.Contains(args, "openapi") || strings.Count(args, "--volume") != 2 {
		t.Errorf("without a document, docker is given: %s", args)
	}
	spec.OpenAPI = "/src/openapi.json"
	if p := runner.Paths(spec); p.OpenAPI != "/etc/seamline/openapi.json" {
		t.Errorf("with a document: %+v", p)
	}
	if args := strings.Join(runner.Args(spec), " "); !strings.Contains(args, "--volume /src/openapi.json:/etc/seamline/openapi.json:ro") {
		t.Errorf("with a document, docker is given: %s", args)
	}
}

// Claim: the registry's runner kind decides which runner starts plugins,
// and an unknown kind gives none.
func TestTheRegistryChoosesTheRunner(t *testing.T) {
	docker, err := NewRunner(RunnerConfig{Kind: "docker", Network: "seamline_sandbox"})
	if d, ok := docker.(*DockerRunner); !ok || err != nil || d.Network != "seamline_sandbox" {
		t.Errorf("docker: %#v, %v", docker, err)
	}
	ecs, err := NewRunner(RunnerConfig{Kind: "ecs", Cluster: "seamline"})
	if e, ok := ecs.(*ECSRunner); !ok || err != nil || e.Config.Cluster != "seamline" {
		t.Errorf("ecs: %#v, %v", ecs, err)
	}
	if local, err := NewRunner(RunnerConfig{Kind: "exec"}); err != nil {
		t.Errorf("exec: %#v, %v", local, err)
	} else if _, ok := local.(*ExecRunner); !ok {
		t.Errorf("exec: %#v", local)
	}
	if none, err := NewRunner(RunnerConfig{Kind: "ssh"}); none != nil || err == nil {
		t.Errorf("an unknown kind gave %#v, %v", none, err)
	}
}
