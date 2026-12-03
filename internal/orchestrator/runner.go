package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// NewRunner returns the runner the registry asks for.
func NewRunner(c RunnerConfig) (Runner, error) {
	switch c.Kind {
	case "docker":
		return &DockerRunner{Network: c.Network}, nil
	case "ecs":
		return &ECSRunner{Config: c}, nil
	case "exec":
		return &ExecRunner{}, nil
	}
	return nil, fmt.Errorf("unknown runner %q", c.Kind)
}

func pluginEnv(s Spec, p Paths) []string {
	env := []string{"SEAMLINE_PROXY=" + s.ProxyURL, "SEAMLINE_JOB=" + p.JobFile, "SEAMLINE_WORK=" + p.WorkDir}
	for k, v := range s.Env {
		env = append(env, k+"="+v)
	}
	return env
}

// logs opens the files a plugin's output is kept in, beside its work
// directory.
func logs(s Spec) (stdout, stderr *os.File, err error) {
	dir := filepath.Dir(s.WorkDir)
	if stdout, err = os.Create(filepath.Join(dir, "stdout.log")); err != nil {
		return nil, nil, err
	}
	if stderr, err = os.Create(filepath.Join(dir, "stderr.log")); err != nil {
		stdout.Close()
		return nil, nil, err
	}
	return stdout, stderr, nil
}

func exitCode(err error) (int, error) {
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode(), nil
	}
	return -1, err
}

// ExecRunner starts a plugin as a local process. It gives no isolation: the
// process can reach whatever the machine can. It exists for tests and for
// developing a plugin, never for scanning.
type ExecRunner struct{}

func (ExecRunner) Paths(s Spec) Paths { return Paths{s.JobFile, s.WorkDir, s.OpenAPI} }

func (r ExecRunner) Run(ctx context.Context, s Spec) (int, error) {
	if len(s.Plugin.Command) == 0 {
		return -1, errors.New("the plugin has no command for the exec runner")
	}
	stdout, stderr, err := logs(s)
	if err != nil {
		return -1, err
	}
	defer stdout.Close()
	defer stderr.Close()
	cmd := exec.CommandContext(ctx, s.Plugin.Command[0], s.Plugin.Command[1:]...)
	// A clean environment: nothing inherited, so no ambient proxy settings
	// or credentials reach the plugin.
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + s.WorkDir}, pluginEnv(s, r.Paths(s))...)
	cmd.Dir = s.WorkDir
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return -1, fmt.Errorf("stopped: %w", ctx.Err())
	}
	return exitCode(err)
}

// DockerRunner starts a plugin as a container on the sandbox network, where
// its only neighbour is the scope proxy. The container gets no capabilities,
// a read-only job file, and one writable directory.
type DockerRunner struct {
	Network string
	// Binary is the docker CLI to use. Empty means "docker".
	Binary string
}

func (DockerRunner) Paths(s Spec) Paths {
	p := Paths{JobFile: "/etc/seamline/job.json", WorkDir: "/work"}
	if s.OpenAPI != "" {
		p.OpenAPI = "/etc/seamline/openapi.json"
	}
	return p
}

func (r DockerRunner) binary() string {
	if r.Binary != "" {
		return r.Binary
	}
	return "docker"
}

// Args returns the docker arguments for a plugin. Values of secret
// environment variables are not in them: docker reads those from its own
// environment, so the ticket never shows in a process listing.
func (r DockerRunner) Args(s Spec) []string {
	p := r.Paths(s)
	args := []string{
		"run", "--rm", "--name", "seamline-" + s.JobID,
		"--network", r.Network,
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--pids-limit", "512",
		// Run as the caller, so the plugin can write its work directory and
		// the files it leaves are the caller's.
		"--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
		"--env", "HOME=/tmp", "--workdir", p.WorkDir,
		"--volume", s.JobFile + ":" + p.JobFile + ":ro",
		"--volume", s.WorkDir + ":" + p.WorkDir,
	}
	if s.OpenAPI != "" {
		args = append(args, "--volume", s.OpenAPI+":"+p.OpenAPI+":ro")
	}
	for _, kv := range pluginEnv(s, p) {
		name := kv[:indexByte(kv, '=')]
		if name == "SEAMLINE_PROXY" {
			args = append(args, "--env", name) // value comes from docker's environment
		} else {
			args = append(args, "--env", kv)
		}
	}
	return append(args, s.Plugin.Image)
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return len(s)
}

// digest says which image a reference names right now: the digest in the
// reference when it has one, otherwise the ID of the local image. It is
// asked just before the run. An image docker has yet to pull has no local
// ID, and the answer is then empty.
func (r DockerRunner) digest(ctx context.Context, image string) string {
	if _, d, pinned := strings.Cut(image, "@"); pinned {
		return d
	}
	ctx, done := context.WithTimeout(ctx, 20*time.Second)
	defer done()
	out, err := exec.CommandContext(ctx, r.binary(), "image", "inspect", "--format", "{{.Id}}", image).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (r DockerRunner) Run(ctx context.Context, s Spec) (int, error) {
	if s.Plugin.Image == "" {
		return -1, errors.New("the plugin has no image for the docker runner")
	}
	stdout, stderr, err := logs(s)
	if err != nil {
		return -1, err
	}
	defer stdout.Close()
	defer stderr.Close()
	if s.ImageDigest != nil {
		*s.ImageDigest = r.digest(ctx, s.Plugin.Image)
	}
	cmd := exec.CommandContext(ctx, r.binary(), r.Args(s)...)
	cmd.Env = append(os.Environ(), "SEAMLINE_PROXY="+s.ProxyURL)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// Stopping the docker CLI does not stop the container, so on timeout
	// the container is killed by name.
	cmd.Cancel = func() error {
		// Bounded: a daemon that does not answer must not hold the run,
		// and with it the app's slot, for good.
		killCtx, done := context.WithTimeout(context.Background(), 20*time.Second)
		defer done()
		kill := exec.CommandContext(killCtx, r.binary(), "kill", "seamline-"+s.JobID)
		kill.WaitDelay = 5 * time.Second
		_ = kill.Run()
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 10 * time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return -1, fmt.Errorf("stopped: %w", ctx.Err())
	}
	code, err := exitCode(err)
	if code == 125 || code == 126 || code == 127 {
		// Docker's own failures: bad image, bad network, cannot start.
		return -1, fmt.Errorf("docker could not start the plugin (exit %d); see stderr.log", code)
	}
	return code, err
}
