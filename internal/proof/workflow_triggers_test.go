package proof

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Triggers that run a workflow with this repository's secrets and write
// token on an event an outside person can cause. A pull request from a fork
// is safe to build only because every workflow here uses the plain
// pull_request trigger, which gives a fork neither.
var triggersThatTrustOutsiders = []string{
	"pull_request_target",
	"workflow_run",
	"issue_comment",
	"issues",
	"discussion",
	"discussion_comment",
}

var inlineTriggers = regexp.MustCompile(`^on:\s*(.+)$`)

// outsiderTriggers returns the listed triggers a workflow file uses, as a
// key under "on:", as a list item, or in the one-line form.
func outsiderTriggers(workflow string) []string {
	var found []string
	for _, line := range strings.Split(workflow, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		words := []string{strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "- "), ":")}
		if m := inlineTriggers.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			words = strings.FieldsFunc(m[1], func(r rune) bool { return strings.ContainsRune("[], \t'\"", r) })
		}
		for _, word := range words {
			for _, trigger := range triggersThatTrustOutsiders {
				if word == trigger {
					found = append(found, trigger)
				}
			}
		}
	}
	return found
}

func TestNoWorkflowRunsWithSecretsOnAnOutsidersEvent(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	more, _ := filepath.Glob("../../.github/workflows/*.yaml")
	for _, file := range append(files, more...) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, trigger := range outsiderTriggers(string(raw)) {
			t.Errorf("%s uses the %s trigger, which gives an outside person's event this repository's secrets", filepath.Base(file), trigger)
		}
	}
}

// The check itself is checked: each spelling of a trigger must be caught,
// and the plain pull_request trigger must pass.
func TestTheTriggerCheckCatchesEachSpelling(t *testing.T) {
	for name, tc := range map[string]struct {
		workflow string
		want     int
	}{
		"key":            {"on:\n  pull_request_target:\n    branches: [main]\n", 1},
		"list item":      {"on:\n  - push\n  - workflow_run\n", 1},
		"one line":       {"on: issue_comment\n", 1},
		"one-line list":  {"on: [push, pull_request_target, issues]\n", 2},
		"quoted":         {"on: [\"discussion\"]\n", 1},
		"plain":          {"on:\n  push:\n  pull_request:\n    paths: [docs/**]\n", 0},
		"in a comment":   {"on:\n  pull_request: # never pull_request_target\n", 0},
		"similar name":   {"on:\n  pull_request_review:\n", 0},
		"text elsewhere": {"jobs:\n  a:\n    steps:\n      - run: echo issues found\n", 0},
	} {
		if got := outsiderTriggers(tc.workflow); len(got) != tc.want {
			t.Errorf("%s: found %v, want %d", name, got, tc.want)
		}
	}
}
