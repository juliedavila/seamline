// Package canary is the harness's own sign-in check. Before any attack
// plugin runs, it asks the app "who am I?" as each persona, through the
// scope proxy like any plugin. A persona that cannot get an authenticated
// answer means the scan would be unauthenticated, which is a failed scan,
// not a clean one.
package canary

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/juliedavila/seamline/internal/pluginkit"
)

// Info identifies the plugin.
var Info = pluginkit.Plugin{Name: "canary", Version: "0.1.0"}

// Check is the outcome for one persona.
type Check struct {
	Status        int    `json:"status"`
	Authenticated bool   `json:"authenticated"`
	Blocked       string `json:"blocked,omitempty"`
}

// Summary is what the canary reports.
type Summary struct {
	Plugin   string           `json:"plugin"`
	Path     string           `json:"path"`
	Personas map[string]Check `json:"personas"`
	// WithoutSession is how the app answered with no session at all. The
	// canary path must refuse that, or it proves nothing.
	WithoutSession int    `json:"status_without_session"`
	OK             bool   `json:"ok"`
	Problem        string `json:"problem,omitempty"`
}

// Run checks every persona in the job against path.
func Run(ctx context.Context, k *pluginkit.Kit, path string) (Summary, error) {
	sum := Summary{Plugin: Info.Name, Path: path, Personas: map[string]Check{}}
	if !strings.HasPrefix(path, "/") {
		sum.Problem = "canary path must start with /"
		return sum, errors.New(sum.Problem)
	}
	if len(k.Job.Personas) == 0 {
		sum.Problem = "the job has no personas to check"
		return sum, errors.New(sum.Problem)
	}
	bare, err := k.Get(ctx, "", path)
	if err != nil {
		sum.Problem = "canary request failed: " + err.Error()
		return sum, errors.New(sum.Problem)
	}
	sum.WithoutSession = bare.Status
	var problems []string
	if bare.OK() {
		problems = append(problems, fmt.Sprintf("%s answers %d with no session, so it cannot show that a persona signed in", path, bare.Status))
	}
	personas := append([]string{}, k.Job.Personas...)
	sort.Strings(personas)
	for _, persona := range personas {
		resp, err := k.Get(ctx, persona, path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("persona %s: %v", persona, err))
			continue
		}
		c := Check{Status: resp.Status, Authenticated: resp.OK(), Blocked: resp.BlockReason}
		sum.Personas[persona] = c
		if !c.Authenticated {
			why := fmt.Sprintf("status %d", resp.Status)
			if resp.BlockReason != "" {
				why = "blocked by the proxy: " + resp.BlockReason
			}
			problems = append(problems, fmt.Sprintf("persona %s did not get an authenticated answer (%s)", persona, why))
		}
	}
	if len(problems) > 0 {
		sum.Problem = strings.Join(problems, "; ")
		return sum, errors.New(sum.Problem)
	}
	sum.OK = true
	return sum, nil
}
