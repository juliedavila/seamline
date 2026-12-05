package orchestrator

import (
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/docsource"
	"github.com/juliedavila/seamline/internal/releasesource"
)

// changedRegistry validates the small registry of quietOrchestrator after
// one change to it.
func changedRegistry(t *testing.T, change func(*Registry)) error {
	t.Helper()
	o, _, _ := quietOrchestrator(t, &quietRunner{})
	change(&o.Registry)
	return o.Registry.Validate()
}

// refused reports whether err is a refusal for the reason given.
func refused(err error, reason string) bool {
	return err != nil && strings.Contains(err.Error(), reason)
}

// Claim: the proxy URL is http or https, has a host and carries no
// credentials. Anything else is refused.
func TestTheProxyURLMustBeHTTPOrHTTPSWithoutCredentials(t *testing.T) {
	for proxy, ok := range map[string]bool{
		"http://proxy.example.test:8080":           true,
		"https://proxy.example.test":               true,
		"ftp://proxy.example.test":                 false,
		"proxy.example.test:8080":                  false,
		"http://":                                  false,
		"":                                         false,
		"https://job:ticket@proxy.example.test":    false,
		"https://job@proxy.example.test":           false,
		"http://proxy.example.test:8080\x7f/a%zzb": false,
	} {
		err := changedRegistry(t, func(r *Registry) { r.ProxyURL = proxy })
		if ok && err != nil {
			t.Errorf("%q was refused: %v", proxy, err)
		}
		if !ok && !refused(err, "proxy_url must be an http(s) URL without credentials") {
			t.Errorf("%q: %v", proxy, err)
		}
	}
}

// Claim: a plugin that uses a proxy service needs a budget of at least one
// service request. Zero is refused, and so is a negative number.
func TestAPluginThatUsesServicesNeedsAServiceBudgetOfAtLeastOne(t *testing.T) {
	with := func(budget int64) error {
		return changedRegistry(t, func(r *Registry) {
			r.Plugins["fake"] = Plugin{Command: []string{"/bin/fake"}, Services: []string{"model"}, ServiceRequests: budget}
			app := r.Apps["orders-api"]
			app.AllowServices = []string{"model"}
			r.Apps["orders-api"] = app
		})
	}
	if err := with(1); err != nil {
		t.Errorf("a budget of one was refused: %v", err)
	}
	for _, budget := range []int64{0, -1} {
		if err := with(budget); !refused(err, "needs service_requests") {
			t.Errorf("a budget of %d: %v", budget, err)
		}
	}
	// A plugin that uses no service needs no budget.
	if err := changedRegistry(t, func(r *Registry) {}); err != nil {
		t.Errorf("a plugin with no services was refused: %v", err)
	}
}

// Claim: a profile needs a plugin, at least one request and at least one
// minute. Zero of either is refused.
func TestAProfileNeedsAtLeastOneRequestAndOneMinute(t *testing.T) {
	with := func(p Profile) error {
		return changedRegistry(t, func(r *Registry) { r.Apps["orders-api"].Profiles["release-fast"] = p })
	}
	if err := with(Profile{Plugins: []string{"fake"}, MaxRequests: 1, MaxMinutes: 1}); err != nil {
		t.Errorf("one request and one minute were refused: %v", err)
	}
	for name, p := range map[string]Profile{
		"no requests":       {Plugins: []string{"fake"}, MaxRequests: 0, MaxMinutes: 1},
		"negative requests": {Plugins: []string{"fake"}, MaxRequests: -1, MaxMinutes: 1},
		"no minutes":        {Plugins: []string{"fake"}, MaxRequests: 1, MaxMinutes: 0},
		"negative minutes":  {Plugins: []string{"fake"}, MaxRequests: 1, MaxMinutes: -1},
		"no plugins":        {MaxRequests: 1, MaxMinutes: 1},
	} {
		if err := with(p); !refused(err, "needs plugins, max_requests and max_minutes") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Claim: an app's environments each need an http(s) base URL and hosts, and
// an app needs at least one environment and one profile.
func TestAnAppNeedsEnvironmentsWithABaseURLAndHosts(t *testing.T) {
	env := func(e Environment) func(*Registry) {
		return func(r *Registry) { r.Apps["orders-api"].Environments["qa"] = e }
	}
	hosts := []string{"orders.example.test:443"}
	for _, base := range []string{"http://orders.example.test", "https://orders.example.test"} {
		if err := changedRegistry(t, env(Environment{BaseURL: base, Hosts: hosts})); err != nil {
			t.Errorf("base URL %q was refused: %v", base, err)
		}
	}
	for name, c := range map[string]struct {
		change func(*Registry)
		reason string
	}{
		"a base URL that is not http(s)": {env(Environment{BaseURL: "ftp://orders.example.test", Hosts: hosts}), "needs a base_url"},
		"no base URL":                    {env(Environment{Hosts: hosts}), "needs a base_url"},
		"no hosts":                       {env(Environment{BaseURL: "https://orders.example.test"}), "needs hosts"},
		"no environments": {func(r *Registry) {
			app := r.Apps["orders-api"]
			app.Environments = nil
			r.Apps["orders-api"] = app
		}, "needs environments and profiles"},
		"no profiles": {func(r *Registry) {
			app := r.Apps["orders-api"]
			app.Profiles = nil
			r.Apps["orders-api"] = app
		}, "needs environments and profiles"},
		"no apps": {func(r *Registry) { r.Apps = nil }, "at least one app is required"},
	} {
		if err := changedRegistry(t, c.change); !refused(err, c.reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Claim: a registry may not hand a plugin any of the variables the harness
// sets itself, and may hand it any other.
func TestAPluginMayNotSetTheHarnesssOwnVariables(t *testing.T) {
	with := func(key string) error {
		return changedRegistry(t, func(r *Registry) {
			r.Plugins["fake"] = Plugin{Command: []string{"/bin/fake"}, Env: map[string]string{key: "x"}}
		})
	}
	for _, key := range []string{"SEAMLINE_PROXY", "SEAMLINE_PROXY_FILE", "SEAMLINE_IO_OUT_URL", "SEAMLINE_JOB", "SEAMLINE_WORK"} {
		if err := with(key); !refused(err, "may not set "+key) {
			t.Errorf("%s: %v", key, err)
		}
	}
	for _, key := range []string{"SEAMLINE_MODEL", "SEAMLINE_JOBS", "SEAMLINE_WORKERS", "HTTP_TIMEOUT"} {
		if err := with(key); err != nil {
			t.Errorf("%s was refused: %v", key, err)
		}
	}
}

// Claim: a pipeline binding is refused unless it names an issuer URL, an
// audience and at least one claim with accepted values, and uses only the
// settings the harness knows.
func TestAPipelineBindingIsValidated(t *testing.T) {
	valid := func() *Pipeline {
		return &Pipeline{Issuer: "https://ci.example.test", Audience: "seamline", Match: map[string][]string{"sub": {"orders"}}}
	}
	with := func(change func(*Pipeline, *Registry)) error {
		return changedRegistry(t, func(r *Registry) {
			p := valid()
			change(p, r)
			app := r.Apps["orders-api"]
			app.Pipeline = p
			r.Apps["orders-api"] = app
		})
	}
	source := &releasesource.Config{URL: "https://releases.example.test/v1/releases/{id}"}

	for name, change := range map[string]func(*Pipeline, *Registry){
		"the plain binding":              func(*Pipeline, *Registry) {},
		"a plain http issuer":            func(p *Pipeline, _ *Registry) { p.Issuer = "http://ci.example.test" },
		"commit from the token":          func(p *Pipeline, _ *Registry) { p.CommitFrom = CommitFromToken; p.CommitClaim = "commit_sha" },
		"reveal the record":              func(p *Pipeline, _ *Registry) { p.Reveal = RevealRecord },
		"reveal the decision only":       func(p *Pipeline, _ *Registry) { p.Reveal = RevealDecision },
		"a profile the app has":          func(p *Pipeline, _ *Registry) { p.Profiles = []string{"release-fast"} },
		"commit from the release source": func(p *Pipeline, r *Registry) { p.CommitFrom = CommitFromReleaseSource; r.ReleaseSource = source },
		"an OpenAPI source at the commit": func(p *Pipeline, _ *Registry) {
			p.OpenAPISource = &docsource.Config{URL: "https://code.example.test/openapi.json?ref={commit}"}
		},
		"GitHub, bound to a ref": func(p *Pipeline, _ *Registry) {
			p.Issuer = GitHubIssuer
			p.Match = map[string][]string{"repository_id": {"42"}, "ref": {"refs/heads/main"}}
		},
		"GitHub, bound to an environment": func(p *Pipeline, _ *Registry) {
			p.Issuer = GitHubIssuer
			p.Match = map[string][]string{"repository_id": {"42"}, "environment": {"qa"}}
		},
		"not GitHub, with no repository": func(p *Pipeline, _ *Registry) { p.Issuer = GitHubIssuer + "/other" },
		"not GitHub, from release records": func(p *Pipeline, r *Registry) {
			p.Issuer = GitHubIssuer + "/other"
			p.CommitFrom = CommitFromReleaseSource
			r.ReleaseSource = source
		},
	} {
		if err := with(change); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}

	for name, c := range map[string]struct {
		change func(*Pipeline, *Registry)
		reason string
	}{
		"no issuer":                   {func(p *Pipeline, _ *Registry) { p.Issuer = "" }, "needs an issuer URL"},
		"an issuer that is not a URL": {func(p *Pipeline, _ *Registry) { p.Issuer = "ci.example.test" }, "needs an issuer URL"},
		"no audience":                 {func(p *Pipeline, _ *Registry) { p.Audience = "" }, "needs an audience"},
		"no claim to match":           {func(p *Pipeline, _ *Registry) { p.Match = nil }, "at least one claim to match"},
		"a claim with no values":      {func(p *Pipeline, _ *Registry) { p.Match["ref"] = nil }, `claim "ref" lists no accepted values`},
		"an unknown commit_from":      {func(p *Pipeline, _ *Registry) { p.CommitFrom = "pipeline" }, "must be token or release_source"},
		"an unknown reveal":           {func(p *Pipeline, _ *Registry) { p.Reveal = "everything" }, "must be record or decision"},
		"a bad OpenAPI source": {func(p *Pipeline, _ *Registry) {
			p.OpenAPISource = &docsource.Config{URL: "https://code.example.test/openapi.json"}
		}, "{commit} exactly once"},
		"a profile the app lacks":      {func(p *Pipeline, _ *Registry) { p.Profiles = []string{"release-fast", "release-deep"} }, `may request profile "release-deep"`},
		"release source, none defined": {func(p *Pipeline, _ *Registry) { p.CommitFrom = CommitFromReleaseSource }, "the registry has no release_source"},
		"release source and a commit claim": {func(p *Pipeline, r *Registry) {
			p.CommitFrom, p.CommitClaim, r.ReleaseSource = CommitFromReleaseSource, "sha", source
		}, "choose one"},
		"GitHub from release records": {func(p *Pipeline, r *Registry) {
			p.Issuer, p.CommitFrom, r.ReleaseSource = GitHubIssuer, CommitFromReleaseSource, source
			p.Match = map[string][]string{"repository_id": {"42"}, "ref": {"refs/heads/main"}}
		}, "would only weaken it"},
		"GitHub without a repository ID": {func(p *Pipeline, _ *Registry) {
			p.Issuer, p.Match = GitHubIssuer, map[string][]string{"repository": {"example/orders"}, "ref": {"refs/heads/main"}}
		}, "must match on repository_id"},
		"GitHub without a ref or environment": {func(p *Pipeline, _ *Registry) {
			p.Issuer, p.Match = GitHubIssuer, map[string][]string{"repository_id": {"42"}}
		}, "must match on ref or environment"},
	} {
		if err := with(c.change); !refused(err, c.reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Claim: a pipeline may always ask for the default profile, by name or by
// naming none, and for another profile only when its binding lists it.
func TestAPipelineMayRequestOnlyTheProfilesItIsAllowed(t *testing.T) {
	p := Pipeline{Profiles: []string{"release-deep"}}
	for profile, want := range map[string]bool{"": true, DefaultProfile: true, "release-deep": true, "nightly": false} {
		if got := p.MayRequest(profile); got != want {
			t.Errorf("profile %q: allowed %v, want %v", profile, got, want)
		}
	}
	if (Pipeline{}).MayRequest("release-deep") {
		t.Error("a binding that lists no profile was allowed one besides the default")
	}
}

// Claim: a registry's sinks and release source are checked when it loads.
func TestARegistrysReleaseSourceIsValidated(t *testing.T) {
	if err := changedRegistry(t, func(r *Registry) {
		r.ReleaseSource = &releasesource.Config{URL: "https://releases.example.test/v1/releases/{id}"}
	}); err != nil {
		t.Errorf("a good release source was refused: %v", err)
	}
	if err := changedRegistry(t, func(r *Registry) {
		r.ReleaseSource = &releasesource.Config{URL: "https://releases.example.test/v1/releases"}
	}); !refused(err, "{id} exactly once") {
		t.Errorf("a release source with no place for the ID: %v", err)
	}
}
