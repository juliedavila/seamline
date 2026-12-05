// The registry: the harness's own record of apps, environments, plugins and
// pipeline bindings. It decides what a release may be scanned with; the
// scanned repository does not.

package orchestrator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/juliedavila/seamline/internal/configsrc"
	"github.com/juliedavila/seamline/internal/envname"

	"github.com/juliedavila/seamline/internal/docsource"
	"github.com/juliedavila/seamline/internal/gate"
	"github.com/juliedavila/seamline/internal/releasesource"
	"github.com/juliedavila/seamline/internal/sink"
)

// Plugin is one entry in the registry's plugin catalogue.
type Plugin struct {
	// Image is the container image, for the docker runner.
	Image string `json:"image,omitempty"`
	// Command is the program to start, for the exec runner.
	Command []string `json:"command,omitempty"`
	// TaskDefinition is the ECS task definition (family or ARN), for the
	// ecs runner.
	TaskDefinition string `json:"task_definition,omitempty"`
	// ReadOnly plugins get a ticket that allows only GET, HEAD and OPTIONS,
	// whatever the app's own method list says.
	ReadOnly bool `json:"read_only,omitempty"`
	// Services are proxy services the plugin needs, such as "model" for an
	// agent plugin, and ServiceRequests is its budget for calling them. A
	// plugin gets a service only for apps that allow it.
	Services        []string `json:"services,omitempty"`
	ServiceRequests int64    `json:"service_requests,omitempty"`
	// Env is extra, non-secret configuration for the plugin, such as which
	// model to use. Secrets never go here: a plugin holds none.
	Env map[string]string `json:"env,omitempty"`
}

// Environment is one deployed, pre-production copy of an app.
type Environment struct {
	BaseURL string `json:"base_url"`
	// Hosts are the host:port targets a job may reach. The scope proxy has
	// its own list and refuses a ticket that goes beyond it.
	Hosts []string `json:"hosts"`
}

// Profile says which plugins run and how much they may do.
type Profile struct {
	Plugins     []string `json:"plugins"`
	MaxRequests int64    `json:"max_requests"`
	MaxMinutes  int      `json:"max_minutes"`
	// Parallel is how many of the profile's plugins run at the same time.
	// 0 or 1 runs them one after another, in the order listed. Plugins that
	// run together send their traffic together, and one that changes data
	// can change what another sees, so raise it only for a target that
	// can take both.
	Parallel int `json:"parallel,omitempty"`
}

// MaxParallel is the most plugins one run may have in progress at once.
const MaxParallel = 8

// App is everything the harness knows about one application.
type App struct {
	Environments map[string]Environment `json:"environments"`
	Personas     []string               `json:"personas,omitempty"`
	// PersonaIdentities says who each persona is to the app: the value the
	// app puts in a resource's owner field for that test account.
	PersonaIdentities map[string]string `json:"persona_identities,omitempty"`
	// CanaryPath is an endpoint that answers 2xx only to a signed-in caller.
	// Required when the app has personas.
	CanaryPath string             `json:"canary_path,omitempty"`
	Methods    []string           `json:"methods,omitempty"`
	DenyPaths  []string           `json:"deny_paths,omitempty"`
	Profiles   map[string]Profile `json:"profiles"`
	// AllowServices lists the proxy services plugins may use while scanning
	// this app. Listing "model" is the decision that an AI agent may see
	// this app's (redacted) responses.
	AllowServices []string `json:"allow_services,omitempty"`
	// Gate is the release gate policy. Without one a run reports findings
	// and decides nothing.
	Gate *gate.Policy `json:"gate,omitempty"`
	// Pipeline is the pipeline allowed to request scans of this app through
	// the harness service. Without one the service refuses the app.
	Pipeline *Pipeline `json:"pipeline,omitempty"`
}

// RunnerConfig says how plugins are started.
type RunnerConfig struct {
	Kind string `json:"kind"` // "docker", "ecs" or "exec"
	// Network is the Docker network plugins are attached to: the sandbox
	// network, whose only neighbour is the scope proxy.
	Network string `json:"network,omitempty"`

	// The rest is for the ecs runner.
	Region  string `json:"region,omitempty"`
	Cluster string `json:"cluster,omitempty"`
	// Subnets and SecurityGroups place plugin tasks in the sandbox: private
	// subnets, and a security group whose only ways out are the scope proxy
	// and S3.
	Subnets        []string `json:"subnets,omitempty"`
	SecurityGroups []string `json:"security_groups,omitempty"`
	// Bucket holds job files and plugin output in transit; Prefix is an
	// optional key prefix.
	Bucket string `json:"bucket,omitempty"`
	Prefix string `json:"prefix,omitempty"`
}

// Registry is the harness-owned source of truth for a run. It is never read
// from the repository being scanned.
type Registry struct {
	// ProxyURL is the scope proxy's address as plugins see it.
	ProxyURL string            `json:"proxy_url"`
	Runner   RunnerConfig      `json:"runner"`
	Canary   Plugin            `json:"canary"`
	Plugins  map[string]Plugin `json:"plugins"`
	Apps     map[string]App    `json:"apps"`
	// Sinks are where finished runs are sent: a bucket, a webhook, a queue.
	Sinks []sink.Config `json:"sinks,omitempty"`
	// ReleaseSource is where the harness looks releases up for itself, for
	// pipelines that cannot prove which commit they run at.
	ReleaseSource *releasesource.Config `json:"release_source,omitempty"`
}

// LoadRegistry reads and validates a registry file.
func LoadRegistry(file string) (Registry, error) {
	var r Registry
	b, err := configsrc.Read(file)
	if err != nil {
		return r, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("parse %s: %w", file, err)
	}
	return r, r.Validate()
}

// Validate reports the first problem in the registry.
func (r Registry) Validate() error {
	if err := r.validateRunner(); err != nil {
		return err
	}
	if len(r.Apps) == 0 {
		return errors.New("registry: at least one app is required")
	}
	for _, s := range r.Sinks {
		if err := s.Validate(); err != nil {
			return fmt.Errorf("registry: %w", err)
		}
	}
	if r.ReleaseSource != nil {
		if err := r.ReleaseSource.Validate(); err != nil {
			return fmt.Errorf("registry: %w", err)
		}
	}
	if err := r.validateStartable(); err != nil {
		return err
	}
	if err := r.validatePlugins(); err != nil {
		return err
	}
	for name, app := range r.Apps {
		if err := r.validateApp(name, app); err != nil {
			return err
		}
	}
	return nil
}

// validatePlugins checks each plugin's service budget and that it sets none
// of the variables the harness sets itself.
func (r Registry) validatePlugins() error {
	for name, p := range r.Plugins {
		if len(p.Services) > 0 && p.ServiceRequests <= 0 {
			return fmt.Errorf("registry: plugin %q uses services, so it needs service_requests", name)
		}
		for key := range p.Env {
			if strings.HasPrefix(key, "SEAMLINE_PROXY") || strings.HasPrefix(key, "SEAMLINE_IO_") || key == "SEAMLINE_JOB" || key == "SEAMLINE_WORK" {
				return fmt.Errorf("registry: plugin %q may not set %s", name, key)
			}
		}
	}
	return nil
}

// validateRunner checks the proxy URL and the runner's settings.
func (r Registry) validateRunner() error {
	if err := r.validateProxyURL(); err != nil {
		return err
	}
	if r.Runner.Kind != "docker" && r.Runner.Kind != "exec" && r.Runner.Kind != "ecs" {
		return errors.New(`registry: runner.kind must be "docker", "ecs" or "exec"`)
	}
	if c := r.Runner; c.Kind == "ecs" && (c.Region == "" || c.Cluster == "" || c.Bucket == "" || len(c.Subnets) == 0 || len(c.SecurityGroups) == 0) {
		return errors.New("registry: the ecs runner needs region, cluster, bucket, subnets and security_groups")
	}
	if r.Runner.Kind == "docker" && r.Runner.Network == "" {
		return errors.New("registry: the docker runner needs the sandbox network's name")
	}
	return nil
}

// validateProxyURL checks that the proxy URL is http(s) and carries no credentials.
func (r Registry) validateProxyURL() error {
	u, err := url.Parse(r.ProxyURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return errors.New("registry: proxy_url must be an http(s) URL without credentials")
	}
	return nil
}

// validateStartable checks that the runner can start every plugin an app
// uses. A plugin the runner cannot start is a mistake to find now, not when
// the first release arrives.
func (r Registry) validateStartable() error {
	for name, app := range r.Apps {
		if len(app.Personas) > 0 {
			if err := r.startable("canary, which app "+strconv.Quote(name)+" needs for its sign-in check,", r.Canary); err != nil {
				return err
			}
		}
		if err := r.profilesStartable(name, app); err != nil {
			return err
		}
	}
	return nil
}

// profilesStartable checks that the runner can start every plugin the app's
// profiles name.
func (r Registry) profilesStartable(name string, app App) error {
	for pname, profile := range app.Profiles {
		for _, pl := range profile.Plugins {
			p, ok := r.Plugins[pl]
			if !ok {
				continue // an unknown plugin is reported with the profile
			}
			if err := r.startable(fmt.Sprintf("plugin %q, in app %q profile %q,", pl, name, pname), p); err != nil {
				return err
			}
		}
	}
	return nil
}

// startable reports what the plugin lacks for the registry's kind of runner.
// What names the plugin in the error.
func (r Registry) startable(what string, p Plugin) error {
	switch {
	case r.Runner.Kind == "docker" && p.Image == "":
		return fmt.Errorf("registry: %s needs an image for the docker runner", what)
	case r.Runner.Kind == "exec" && len(p.Command) == 0:
		return fmt.Errorf("registry: %s needs a command for the exec runner", what)
	case r.Runner.Kind == "ecs" && p.TaskDefinition == "":
		return fmt.Errorf("registry: %s needs a task_definition for the ecs runner", what)
	}
	return nil
}

// validateApp checks one app: its environments, pipeline, gate policy,
// personas and profiles.
func (r Registry) validateApp(name string, app App) error {
	if len(app.Environments) == 0 || len(app.Profiles) == 0 {
		return fmt.Errorf("registry: app %q needs environments and profiles", name)
	}
	if err := validateEnvironments(name, app); err != nil {
		return err
	}
	if err := r.validateAppPipeline(name, app); err != nil {
		return err
	}
	if app.Gate != nil {
		if err := app.Gate.Validate(); err != nil {
			return fmt.Errorf("registry: app %q: %w", name, err)
		}
	}
	if err := validatePersonas(name, app); err != nil {
		return err
	}
	for pname, p := range app.Profiles {
		if err := r.validateProfile(name, app, pname, p); err != nil {
			return err
		}
	}
	return nil
}

// validateEnvironments checks that every environment is pre-production and
// has a base URL and hosts.
func validateEnvironments(name string, app App) error {
	for envName, env := range app.Environments {
		if envname.Production(envName) {
			return fmt.Errorf("registry: app %q lists a production environment; Seamline scans pre-production only", name)
		}
		if !strings.HasPrefix(env.BaseURL, "http://") && !strings.HasPrefix(env.BaseURL, "https://") {
			return fmt.Errorf("registry: app %q environment %q needs a base_url", name, envName)
		}
		if len(env.Hosts) == 0 {
			return fmt.Errorf("registry: app %q environment %q needs hosts", name, envName)
		}
	}
	return nil
}

// validateAppPipeline checks the app's pipeline binding, if it has one,
// against the app's profiles and the registry's release source.
func (r Registry) validateAppPipeline(name string, app App) error {
	if app.Pipeline == nil {
		return nil
	}
	if err := app.Pipeline.validate(); err != nil {
		return fmt.Errorf("registry: app %q: %w", name, err)
	}
	for _, profile := range app.Pipeline.Profiles {
		if _, ok := app.Profiles[profile]; !ok {
			return fmt.Errorf("registry: app %q: pipeline may request profile %q, which the app does not have", name, profile)
		}
	}
	if app.Pipeline.CommitFrom == CommitFromReleaseSource && r.ReleaseSource == nil {
		return fmt.Errorf("registry: app %q takes its commit from the release source, but the registry has no release_source", name)
	}
	return nil
}

// validatePersonas checks that each persona identity belongs to a listed
// persona and to no other, and that an app with personas has a canary path.
func validatePersonas(name string, app App) error {
	identities := map[string]string{}
	for persona, identity := range app.PersonaIdentities {
		if !slices.Contains(app.Personas, persona) || identity == "" {
			return fmt.Errorf("registry: app %q: persona_identities needs a non-empty identity for a persona the app lists, got %q", name, persona)
		}
		if other, taken := identities[identity]; taken {
			return fmt.Errorf("registry: app %q: personas %q and %q have the same identity", name, other, persona)
		}
		identities[identity] = persona
	}
	if len(app.Personas) > 0 && !strings.HasPrefix(app.CanaryPath, "/") {
		return fmt.Errorf("registry: app %q has personas, so it needs a canary_path", name)
	}
	return nil
}

// validateProfile checks one profile's limits and the plugins it names.
func (r Registry) validateProfile(name string, app App, pname string, p Profile) error {
	if len(p.Plugins) == 0 || p.MaxRequests <= 0 || p.MaxMinutes <= 0 {
		return fmt.Errorf("registry: app %q profile %q needs plugins, max_requests and max_minutes", name, pname)
	}
	if p.Parallel > 1 {
		// A plugin that changes data while another compares answers
		// before and after would spoil the other's evidence.
		for _, pl := range p.Plugins {
			if r.Plugins[pl].Env[PersonaSwapWritesEnv] == "1" {
				return fmt.Errorf("registry: app %q profile %q: plugin %q sends writes, so the profile's plugins must run one at a time (parallel 0 or 1)", name, pname, pl)
			}
		}
	}
	if p.Parallel < 0 || p.Parallel > MaxParallel {
		return fmt.Errorf("registry: app %q profile %q: parallel must be between 0 and %d", name, pname, MaxParallel)
	}
	listed := map[string]bool{}
	for _, plugin := range p.Plugins {
		// Each plugin has one directory in a run, named after it.
		if listed[plugin] {
			return fmt.Errorf("registry: app %q profile %q lists plugin %q twice", name, pname, plugin)
		}
		listed[plugin] = true
		def, ok := r.Plugins[plugin]
		if !ok {
			return fmt.Errorf("registry: app %q profile %q names unknown plugin %q", name, pname, plugin)
		}
		for _, svc := range def.Services {
			if !slices.Contains(app.AllowServices, svc) {
				return fmt.Errorf("registry: app %q profile %q runs plugin %q, which needs the %q service the app does not allow", name, pname, plugin, svc)
			}
		}
	}
	return nil
}

// Pipeline binds an app to the one pipeline allowed to request its scans.
// The harness verifies the pipeline's workload token and compares its
// claims with Match; nothing the pipeline merely says about itself counts.
type Pipeline struct {
	// Issuer is the OIDC issuer of the pipeline's workload tokens, for
	// example https://token.actions.githubusercontent.com.
	Issuer string `json:"issuer"`
	// Audience is the audience the token must be issued for: this harness.
	Audience string `json:"audience"`
	// Match lists, per claim, the values that are accepted. Every claim
	// listed must match. Bind to identifiers that cannot be renamed or
	// reused, such as GitHub's repository_id, never to a name alone.
	Match map[string][]string `json:"match"`
	// CommitClaim names the claim holding the commit the pipeline runs at.
	// The release's commit must equal it. Default "sha".
	CommitClaim string `json:"commit_claim,omitempty"`

	// CommitFrom says where the commit to scan comes from. "token" (the
	// default) takes it from the workload token. "release_source" is for a
	// pipeline whose token names no commit: the pipeline hands over a
	// release ID and the harness reads the commit from the release record.
	CommitFrom string `json:"commit_from,omitempty"`
	// ReleaseComponent is the app's name in the release record system, when
	// it differs from its name in this registry.
	ReleaseComponent string `json:"release_component,omitempty"`
	// Reveal says how much of a run the pipeline may read back. "record"
	// (the default) is the whole run record. "decision" is the status, the
	// finding count and the gate's decision only: use it when the token
	// identifies less than one pipeline, so that anyone else who can obtain
	// the same token learns nothing about the app's flaws.
	Reveal string `json:"reveal,omitempty"`
	// Profiles lists the app's profiles this pipeline may ask for besides
	// the default. A profile decides which plugins run, so the choice is
	// the harness's: empty means the pipeline gets the default and nothing
	// else.
	Profiles []string `json:"profiles,omitempty"`
	// OpenAPISource is where the harness reads the app's OpenAPI document
	// for itself, at the commit being released. With it set, a document
	// the pipeline sends is ignored. Without it, the harness believes the
	// pipeline about which document belongs to the commit.
	OpenAPISource *docsource.Config `json:"openapi_source,omitempty"`
}

// DefaultProfile is the profile a release is scanned with when it names none.
const DefaultProfile = "release-fast"

// MayRequest reports whether the pipeline may ask for the named profile.
func (p Pipeline) MayRequest(profile string) bool {
	if profile == "" || profile == DefaultProfile {
		return true
	}
	for _, allowed := range p.Profiles {
		if allowed == profile {
			return true
		}
	}
	return false
}

// The values of Pipeline.CommitFrom and Pipeline.Reveal.
const (
	CommitFromToken         = "token"
	CommitFromReleaseSource = "release_source"
	RevealRecord            = "record"
	RevealDecision          = "decision"
)

// GitHubIssuer is the issuer of GitHub Actions workload tokens.
const GitHubIssuer = "https://token.actions.githubusercontent.com"

// validate reports the first problem in the pipeline binding.
func (p Pipeline) validate() error {
	if !strings.HasPrefix(p.Issuer, "https://") && !strings.HasPrefix(p.Issuer, "http://") {
		return errors.New("pipeline needs an issuer URL")
	}
	if p.Audience == "" {
		return errors.New("pipeline needs an audience, so a token minted for another service is refused")
	}
	if len(p.Match) == 0 {
		return errors.New("pipeline needs at least one claim to match")
	}
	if p.OpenAPISource != nil {
		if err := p.OpenAPISource.Validate(); err != nil {
			return err
		}
	}
	for claim, values := range p.Match {
		if len(values) == 0 {
			return fmt.Errorf("pipeline claim %q lists no accepted values", claim)
		}
	}
	switch p.CommitFrom {
	case "", CommitFromToken, CommitFromReleaseSource:
	default:
		return fmt.Errorf("pipeline commit_from %q must be token or release_source", p.CommitFrom)
	}
	switch p.Reveal {
	case "", RevealRecord, RevealDecision:
	default:
		return fmt.Errorf("pipeline reveal %q must be record or decision", p.Reveal)
	}
	if p.CommitFrom == CommitFromReleaseSource && p.CommitClaim != "" {
		return errors.New("pipeline sets both commit_claim and commit_from release_source; choose one")
	}
	if p.Issuer == GitHubIssuer {
		return p.validateGitHub()
	}
	return nil
}

// validateGitHub applies the extra rules for a pipeline whose tokens come
// from GitHub Actions.
func (p Pipeline) validateGitHub() error {
	if p.CommitFrom == CommitFromReleaseSource {
		return errors.New("a GitHub pipeline's token names its commit; commit_from release_source would only weaken it")
	}
	// A repository name can be renamed or re-registered by someone
	// else; its numeric ID cannot.
	if len(p.Match["repository_id"]) == 0 {
		return errors.New("a GitHub pipeline must match on repository_id")
	}
	if len(p.Match["ref"]) == 0 && len(p.Match["environment"]) == 0 {
		return errors.New("a GitHub pipeline must match on ref or environment, or any branch and any pull request could request a scan")
	}
	return nil
}
