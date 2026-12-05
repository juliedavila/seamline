package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/jobio"
	"github.com/juliedavila/seamline/internal/sigv4"
)

// ECSRunner starts each plugin as an AWS Fargate task.
//
// The task has three containers that share one scratch volume: "fetch"
// downloads the job file, "plugin" is the unmodified plugin image with its
// command started through the seamline-io helper, and "collect" uploads the
// plugin's output once the helper marks that it has exited. The files move
// through S3 by presigned URL, so the task has no IAM task role, and the
// URLs go only to the two helper containers, never to the plugin.
//
// The runner drives AWS through the AWS CLI, which must be installed where
// the orchestrator runs. The task's network isolation (its only routes are
// the scope proxy and S3) is set up by the infrastructure code, not here.
type ECSRunner struct {
	Config RunnerConfig
	// Binary is the AWS CLI to use. Empty means "aws".
	Binary string
	// S3Endpoint overrides the S3 address in presigned URLs. For tests.
	S3Endpoint string
	// Poll is how often to check a running task. Zero means 5 seconds.
	Poll time.Duration
}

// Container names the task definition must use.
const (
	ecsFetch   = "fetch"
	ecsPlugin  = "plugin"
	ecsCollect = "collect"
	ecsDir     = "/seamline" // where the shared volume is mounted in every container
)

// StartupAllowance is the extra time a task gets before its plugin's own
// time limit starts to matter: Fargate has to place the task and pull three
// images first.
func (ECSRunner) StartupAllowance() time.Duration { return 5 * time.Minute }

func (ECSRunner) Paths(s Spec) Paths {
	p := Paths{JobFile: ecsDir + "/in/job.json", WorkDir: ecsDir + "/work"}
	if s.OpenAPI != "" {
		p.OpenAPI = ecsDir + "/in/openapi.json"
	}
	return p
}

func (r ECSRunner) aws(ctx context.Context, args ...string) ([]byte, error) {
	bin := r.Binary
	if bin == "" {
		bin = "aws"
	}
	cmd := exec.CommandContext(ctx, bin, append(args, "--region", r.Config.Region)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return nil, fmt.Errorf("aws %s %s: %v: %s", args[0], args[1], err, msg)
	}
	return stdout.Bytes(), nil
}

func (r ECSRunner) credentials(ctx context.Context) (sigv4.Credentials, error) {
	out, err := r.aws(ctx, "configure", "export-credentials", "--format", "process")
	if err != nil {
		return sigv4.Credentials{}, err
	}
	var c struct {
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		SessionToken    string `json:"SessionToken"`
	}
	if err := json.Unmarshal(out, &c); err != nil || c.AccessKeyID == "" {
		return sigv4.Credentials{}, errors.New("the AWS CLI returned no credentials")
	}
	return sigv4.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken}, nil
}

type kv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (r ECSRunner) Run(ctx context.Context, s Spec) (int, error) {
	if s.Plugin.TaskDefinition == "" {
		return -1, errors.New("the plugin has no task definition for the ecs runner")
	}
	stdout, stderr, err := logs(s)
	if err != nil {
		return -1, err
	}
	defer stdout.Close()
	defer stderr.Close()
	note := func(format string, args ...any) { fmt.Fprintf(stderr, format+"\n", args...) }

	// Starting and stopping must still work after the plugin's own deadline.
	control, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.Timeout+r.StartupAllowance()+5*time.Minute)
	defer cancel()

	prefix := strings.Trim(r.Config.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	base := prefix + "jobs/" + s.JobID + "/"
	bucket := "s3://" + r.Config.Bucket + "/"
	tmp, err := os.MkdirTemp("", "seamline-ecs-")
	if err != nil {
		return -1, err
	}
	defer os.RemoveAll(tmp)

	if err := r.upload(control, s, bucket+base, tmp); err != nil {
		return -1, err
	}
	overrides, err := r.overrides(control, s, base)
	if err != nil {
		return -1, err
	}
	// The overrides carry the signed URLs. They go to the CLI in a private
	// file, not on its command line, and the file is removed.
	overridesFile := filepath.Join(tmp, "overrides.json")
	if err := os.WriteFile(overridesFile, overrides, 0o600); err != nil {
		return -1, err
	}
	task, err := r.start(control, s, overridesFile)
	if err != nil {
		return -1, err
	}
	note("task %s", task)
	fmt.Fprintf(stdout, "The plugin ran as ECS task %s; its output is in the task's log group.\n", task)

	final, err := r.wait(ctx, control, task, note)
	if err != nil {
		return -1, err
	}
	note("task stopped: %s", final.StoppedReason)
	code, err := final.exit(s, note)
	if err != nil {
		return -1, err
	}

	archive := filepath.Join(tmp, "out.tgz")
	if _, err := r.aws(control, "s3", "cp", bucket+base+"out.tgz", archive, "--only-show-errors"); err != nil {
		return -1, err
	}
	f, err := os.Open(archive)
	if err != nil {
		return -1, err
	}
	defer f.Close()
	if err := jobio.Unpack(f, s.WorkDir); err != nil {
		return -1, err
	}
	return code, nil
}

// upload puts the job's input files where the task will fetch them from.
func (r ECSRunner) upload(ctx context.Context, s Spec, dest, tmp string) error {
	if _, err := r.aws(ctx, "s3", "cp", s.JobFile, dest+"in/job.json", "--only-show-errors"); err != nil {
		return err
	}
	if s.OpenAPI != "" {
		if _, err := r.aws(ctx, "s3", "cp", s.OpenAPI, dest+"in/openapi.json", "--only-show-errors"); err != nil {
			return err
		}
	}
	// The proxy address carries the ticket. It travels as a file beside
	// the job, not as a task override: overrides are recorded in CloudTrail
	// and shown by DescribeTasks to anyone with read access.
	proxyFile := filepath.Join(tmp, "proxy")
	if err := os.WriteFile(proxyFile, []byte(s.ProxyURL+"\n"), 0o600); err != nil {
		return err
	}
	_, err := r.aws(ctx, "s3", "cp", proxyFile, dest+"in/"+jobio.ProxyFile, "--only-show-errors")
	return err
}

// overrides builds what each of the task's three containers is told: signed
// URLs for the two helpers, and the plugin's own settings.
func (r ECSRunner) overrides(ctx context.Context, s Spec, base string) ([]byte, error) {
	creds, err := r.credentials(ctx)
	if err != nil {
		return nil, err
	}
	store := sigv4.S3{Region: r.Config.Region, Bucket: r.Config.Bucket, Endpoint: r.S3Endpoint}
	// The URLs outlive the plugin's time limit by a few minutes and no more.
	ttl, now := s.Timeout+r.StartupAllowance()+5*time.Minute, time.Now()
	sign := func(method, key string) string {
		if err != nil {
			return ""
		}
		var u string
		u, err = sigv4.Presign(creds, store, method, base+key, now, ttl)
		return u
	}
	fetchEnv := []kv{{"SEAMLINE_IO_DIR", ecsDir}, {"SEAMLINE_IO_JOB_URL", sign("GET", "in/job.json")},
		{"SEAMLINE_IO_PROXY_URL", sign("GET", "in/"+jobio.ProxyFile)}}
	if s.OpenAPI != "" {
		fetchEnv = append(fetchEnv, kv{"SEAMLINE_IO_OPENAPI_URL", sign("GET", "in/openapi.json")})
	}
	collectEnv := []kv{{"SEAMLINE_IO_DIR", ecsDir}, {"SEAMLINE_IO_OUT_URL", sign("PUT", "out.tgz")},
		{"SEAMLINE_IO_WAIT_SECONDS", fmt.Sprintf("%d", int(s.Timeout.Seconds()))}}
	if err != nil {
		return nil, err
	}
	var pluginVars []kv
	for _, e := range pluginEnv(s, r.Paths(s)) {
		name, value, _ := strings.Cut(e, "=")
		if name == "SEAMLINE_PROXY" {
			// Where to find it, not what it is.
			name, value = jobio.ProxyFileEnv, ecsDir+"/in/"+jobio.ProxyFile
		}
		pluginVars = append(pluginVars, kv{name, value})
	}
	return json.Marshal(map[string]any{"containerOverrides": []map[string]any{
		{"name": ecsFetch, "environment": fetchEnv},
		{"name": ecsPlugin, "environment": pluginVars},
		{"name": ecsCollect, "environment": collectEnv},
	}})
}

// start runs the plugin's task and returns its ARN.
func (r ECSRunner) start(ctx context.Context, s Spec, overridesFile string) (string, error) {
	network := fmt.Sprintf("awsvpcConfiguration={subnets=[%s],securityGroups=[%s],assignPublicIp=DISABLED}",
		strings.Join(r.Config.Subnets, ","), strings.Join(r.Config.SecurityGroups, ","))
	out, err := r.aws(ctx, "ecs", "run-task", "--cluster", r.Config.Cluster, "--launch-type", "FARGATE",
		"--task-definition", s.Plugin.TaskDefinition, "--network-configuration", network,
		"--overrides", "file://"+overridesFile, "--started-by", "seamline", "--count", "1", "--output", "json")
	if err != nil {
		return "", err
	}
	var started struct {
		Tasks    []struct{ TaskArn string }        `json:"tasks"`
		Failures []struct{ Reason, Detail string } `json:"failures"`
	}
	if err := json.Unmarshal(out, &started); err != nil || len(started.Tasks) != 1 || started.Tasks[0].TaskArn == "" {
		reason := "no task was started"
		if len(started.Failures) > 0 {
			reason = started.Failures[0].Reason + " " + started.Failures[0].Detail
		}
		return "", fmt.Errorf("ecs run-task: %s", strings.TrimSpace(reason))
	}
	return started.Tasks[0].TaskArn, nil
}

// ecsTask is what describe-tasks says about a task.
type ecsTask struct {
	LastStatus    string `json:"lastStatus"`
	StoppedReason string `json:"stoppedReason"`
	Containers    []struct {
		Name        string `json:"name"`
		ExitCode    *int   `json:"exitCode"`
		Reason      string `json:"reason"`
		ImageDigest string `json:"imageDigest"`
	} `json:"containers"`
}

// wait polls the task until it stops. If ctx ends first, or AWS stops
// answering, it stops the task rather than leave the plugin running.
func (r ECSRunner) wait(ctx, control context.Context, task string, note func(string, ...any)) (ecsTask, error) {
	poll := r.Poll
	if poll == 0 {
		poll = 5 * time.Second
	}
	var final ecsTask
	failures := 0
	for {
		// One poll gets one minute: an AWS call that never answers must
		// not hold the run, and the app's slot, for the whole time limit.
		pollCtx, cancelPoll := context.WithTimeout(control, time.Minute)
		out, err := r.aws(pollCtx, "ecs", "describe-tasks", "--cluster", r.Config.Cluster, "--tasks", task, "--output", "json")
		cancelPoll()
		var described struct {
			Tasks []json.RawMessage `json:"tasks"`
		}
		if err == nil && (json.Unmarshal(out, &described) != nil || len(described.Tasks) != 1 || json.Unmarshal(described.Tasks[0], &final) != nil) {
			err = errors.New("ecs describe-tasks: the task was not found")
		}
		if err != nil {
			// One failed poll is not the end of the task: throttling and
			// brief network faults are ordinary. Several in a row is.
			if failures++; failures >= maxPollFailures {
				// Stop the task before giving up on it. Without this, a run
				// that ends here as an error would leave its plugin
				// attacking the app.
				stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				_, stopErr := r.aws(stopCtx, "ecs", "stop-task", "--cluster", r.Config.Cluster, "--task", task, "--reason", "Seamline lost track of the task", "--output", "json")
				cancel()
				note("gave up on the task and stopped it (stop error: %v)", stopErr)
				return final, err
			}
			note("status poll failed (%d of %d): %v", failures, maxPollFailures, err)
			final.LastStatus = ""
		} else {
			failures = 0
		}
		if final.LastStatus == "STOPPED" {
			return final, nil
		}
		select {
		case <-ctx.Done():
			// Out of time: stop the task rather than leave it running.
			_, stopErr := r.aws(control, "ecs", "stop-task", "--cluster", r.Config.Cluster, "--task", task, "--reason", "Seamline time limit", "--output", "json")
			note("stopped at the time limit (stop error: %v)", stopErr)
			return final, fmt.Errorf("stopped: %w", ctx.Err())
		case <-time.After(poll):
		}
	}
}

// exit reads the plugin's exit code from a stopped task. A task whose
// helpers failed has no result to trust, whatever the plugin exited with.
func (t ecsTask) exit(s Spec, note func(string, ...any)) (int, error) {
	exit := map[string]*int{}
	for _, c := range t.Containers {
		exit[c.Name] = c.ExitCode
		if c.Name == ecsPlugin && s.ImageDigest != nil {
			*s.ImageDigest = c.ImageDigest
		}
		if c.Reason != "" {
			note("container %s: %s", c.Name, c.Reason)
		}
	}
	if code := exit[ecsFetch]; code == nil || *code != 0 {
		return -1, fmt.Errorf("the task could not fetch its job file (%s)", t.StoppedReason)
	}
	if exit[ecsPlugin] == nil {
		return -1, fmt.Errorf("the plugin container did not run to an exit (%s)", t.StoppedReason)
	}
	if code := exit[ecsCollect]; code == nil || *code != 0 {
		return -1, fmt.Errorf("the task could not send back the plugin's output (%s)", t.StoppedReason)
	}
	return *exit[ecsPlugin], nil
}

// maxPollFailures is how many status polls in a row may fail before the
// runner stops the task and gives up.
const maxPollFailures = 5
