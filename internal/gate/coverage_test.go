package gate

import (
	"strings"
	"testing"
)

// Claim: a scan in which a plugin tested no operation is not a pass. It is
// held for review, says which plugin, and no intent approval clears it.
func TestAPluginThatTestedNothingHoldsTheRelease(t *testing.T) {
	policy := Policy{Mode: Enforce}
	clean := in()
	if d := Evaluate(policy, clean); d.Decision != Pass || len(d.UntestedPlugins) != 0 {
		t.Fatalf("a clean run: %s %v", d.Decision, d.Reasons)
	}
	empty := in()
	empty.Untested = []string{"persona-swap"}
	d := Evaluate(policy, empty)
	if d.Decision != Review || !d.BlocksRelease || len(d.UntestedPlugins) != 1 || !strings.Contains(strings.Join(d.Reasons, "\n"), "persona-swap ran and tested no operation") {
		t.Fatalf("want review naming the plugin, got %s blocks=%v %v", d.Decision, d.BlocksRelease, d.Reasons)
	}
	// An approval of the document is about declared access, not coverage.
	doc, _ := Evaluate(policy, empty).Intent.DocumentSHA256, 0
	policy.IntentApprovals = []IntentApproval{{DocumentSHA256: doc, ApprovedBy: "sec", Reason: "r"}}
	if d := Evaluate(policy, empty); d.Decision != Review {
		t.Errorf("an intent approval cleared an empty scan: %s", d.Decision)
	}
	// A blocking flaw is still the worse news.
	flawed := in(high("fp-000000000000001", "CWE-639|GET /orders/{id}|id"))
	flawed.Untested = []string{"agent"}
	if d := Evaluate(Policy{Mode: Enforce}, flawed); d.Decision != Fail {
		t.Errorf("want fail, got %s", d.Decision)
	}
}

// Claim: each flaw says which run first reported it, so a reader can tell a
// regression from the backlog; and the first sighting, once stored, is
// never replaced by a later run.
func TestAFlawRemembersTheRunThatFirstReportedIt(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	key := "CWE-639|GET /orders/{id}|id"
	judge := func(run string) Decision {
		t.Helper()
		input := in(high("fp-000000000000001", key))
		input.Run = Seen{RunID: run, Commit: "c-" + run, At: "2026-01-01T00:00:00Z"}
		var err error
		if input.Known, err = store.Known("orders-api", "qa"); err != nil {
			t.Fatal(err)
		}
		d := Evaluate(Policy{Mode: Enforce}, input)
		if err := store.Remember("orders-api", "qa", d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	first := judge("run-1")
	if fl := first.Blocking[0]; !fl.New || fl.FirstSeen.RunID != "run-1" {
		t.Fatalf("first run: %+v", fl)
	}
	second := judge("run-2")
	if fl := second.Blocking[0]; fl.New || fl.FirstSeen.RunID != "run-1" || fl.FirstSeen.Commit != "c-run-1" {
		t.Fatalf("second run should point at the first: %+v", fl)
	}
	// Judging the first run again does not make the flaw new to run 2, and
	// does not rewrite what is stored.
	again := judge("run-1")
	if fl := again.Blocking[0]; !fl.New || fl.FirstSeen.RunID != "run-1" {
		t.Errorf("the first run, judged again: %+v", fl)
	}
	known, _ := store.Known("orders-api", "qa")
	if len(known) != 1 || known[key].RunID != "run-1" {
		t.Errorf("stored sightings: %v", known)
	}
	// Even a decision reached without the stored sightings cannot replace one.
	blind := in(high("fp-000000000000001", key))
	blind.Run = Seen{RunID: "run-3", Commit: "c-run-3"}
	if err := store.Remember("orders-api", "qa", Evaluate(Policy{Mode: Enforce}, blind)); err != nil {
		t.Fatal(err)
	}
	if known, _ := store.Known("orders-api", "qa"); known[key].RunID != "run-1" {
		t.Errorf("a later run replaced the first sighting: %v", known)
	}
	// Another environment starts with nothing.
	if other, _ := store.Known("orders-api", "staging"); len(other) != 0 {
		t.Errorf("sightings crossed environments: %v", other)
	}
}
