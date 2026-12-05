package gate

import (
	"strings"
	"testing"
	"time"
)

// reasonsAre checks that the decision gives exactly these reasons, in this
// order. Each want is a part of the reason's text.
func reasonsAre(t *testing.T, name string, d Decision, want ...string) {
	t.Helper()
	if len(d.Reasons) != len(want) {
		t.Errorf("%s: want %d reason(s), got %d: %q", name, len(want), len(d.Reasons), d.Reasons)
		return
	}
	for i, part := range want {
		if !strings.Contains(d.Reasons[i], part) {
			t.Errorf("%s: reason %d is %q, want it to say %q", name, i+1, d.Reasons[i], part)
		}
	}
}

func approvedBy(sum string) []IntentApproval {
	return []IntentApproval{{DocumentSHA256: sum, ApprovedBy: "security-lead", Reason: "read and agreed"}}
}

// Claim: a pass gives no reasons. A reader who sees a reason knows that
// something was found.
func TestACleanRunGivesNoReasons(t *testing.T) {
	d := Evaluate(Policy{Mode: Enforce}, in())
	if d.Decision != Pass {
		t.Fatalf("%+v", d)
	}
	reasonsAre(t, "clean run", d)
}

// Claim: a failed gate says how many flaws block and at what severity, and
// says nothing else.
func TestABlockingFlawIsTheOnlyReasonGivenForIt(t *testing.T) {
	d := Evaluate(Policy{Mode: Enforce}, in(high("aaaaaaaaaaaaaaaa", "k1"), high("bbbbbbbbbbbbbbbb", "k2")))
	if d.Decision != Fail {
		t.Fatalf("%+v", d)
	}
	reasonsAre(t, "two blocking flaws", d, "2 confirmed flaw(s) at or above severity 4")
}

// Claim: a broken floor rule is counted in the reasons, and says nothing else.
func TestABrokenFloorRuleIsTheOnlyReasonGivenForIt(t *testing.T) {
	// The stored document already opens /orders to everyone, so nothing is widened.
	p := Policy{Mode: Enforce, Floor: []FloorRule{{PathPrefix: "/orders", Only: []string{"admin"}}}}
	d := Evaluate(p, in())
	if d.Decision != Fail || len(d.Intent.Floor) != 1 {
		t.Fatalf("%+v", d)
	}
	reasonsAre(t, "one floor violation", d, "1 floor rule violation(s)")
}

// Claim: widened access is reported as waiting for security until that exact
// document is approved, and as approved, with the approver, after.
func TestWidenedAccessSaysWhetherItWasApproved(t *testing.T) {
	i := in()
	i.Document = openapi([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "get /admin/users": {"admin", "support"}})
	d := Evaluate(Policy{Mode: Enforce}, i)
	if d.Decision != Review {
		t.Fatalf("%+v", d)
	}
	reasonsAre(t, "unapproved", d, "the release widens declared access in 1 place(s); security must approve document "+d.Intent.DocumentSHA256)

	d = Evaluate(Policy{Mode: Enforce, IntentApprovals: approvedBy(d.Intent.DocumentSHA256)}, i)
	if d.Decision != Pass {
		t.Fatalf("approved: %+v", d)
	}
	reasonsAre(t, "approved", d, "widened access in 1 place(s), approved by security-lead")
}

// Claim: an operation open to no test persona is reported as untested and
// waiting for security until the document is approved, and as approved,
// with the approver, after. It is never reported as widening.
func TestAnOperationOpenToNobodySaysWhetherItWasApproved(t *testing.T) {
	i := in()
	i.Personas = []string{"admin", "customer"}
	i.Document = openapi([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "get /admin/users": {}})
	i.Baseline = i.Document
	d := Evaluate(Policy{Mode: Enforce}, i)
	if d.Decision != Review || len(d.Intent.Untestable) != 1 || len(d.Intent.Widened) != 0 {
		t.Fatalf("%+v", d)
	}
	reasonsAre(t, "unapproved", d, "1 operation(s) are declared open to no test persona, so their access control was not tested; security must approve document "+d.Intent.DocumentSHA256)

	d = Evaluate(Policy{Mode: Enforce, IntentApprovals: approvedBy(d.Intent.DocumentSHA256)}, i)
	if d.Decision != Pass {
		t.Fatalf("approved: %+v", d)
	}
	reasonsAre(t, "approved", d, "1 operation(s) declared open to no test persona were not tested, approved by security-lead")
}

// Claim: a first document is reported as waiting for security until it is
// approved, and as a first declaration, with the approver, after.
func TestAFirstDocumentSaysWhetherItWasApproved(t *testing.T) {
	i := in()
	i.Baseline = nil
	d := Evaluate(Policy{Mode: Enforce}, i)
	if d.Decision != Review {
		t.Fatalf("%+v", d)
	}
	reasonsAre(t, "unapproved", d, "no accepted OpenAPI document is stored for this app and environment, so there is nothing to compare this one with; security must approve document "+d.Intent.DocumentSHA256)

	d = Evaluate(Policy{Mode: Enforce, IntentApprovals: approvedBy(d.Intent.DocumentSHA256)}, i)
	if d.Decision != Pass {
		t.Fatalf("approved: %+v", d)
	}
	reasonsAre(t, "approved", d, "first declaration for this app and environment, approved by security-lead")
}

// Claim: a suppression that no longer applies is counted in the reasons, so
// a reader sees why a finding they had set aside blocks again.
func TestALapsedSuppressionIsGivenAsAReason(t *testing.T) {
	f := high("aaaaaaaaaaaaaaaa", "k1")
	sup := func(expires string) Policy {
		return Policy{Mode: Enforce, Suppressions: []Suppression{{Fingerprint: f.Fingerprint, Reason: "fix scheduled", ApprovedBy: "security-lead", Expires: expires}}}
	}
	reasonsAre(t, "applies", Evaluate(sup("2026-06-30"), in(f)))
	reasonsAre(t, "expired", Evaluate(sup("2026-05-31"), in(f)),
		"1 confirmed flaw(s) at or above severity 4", "1 suppression(s) no longer apply")
	reasonsAre(t, "runs too long", Evaluate(sup("2030-01-01"), in(f)),
		"suppression aaaaaaaaaaaaaaaa is ignored: it runs more than 180 days", "1 confirmed flaw(s) at or above severity 4", "1 suppression(s) no longer apply")
}

// Claim: a scan that did not complete says so, and adds the run's own
// account of what went wrong only when there is one.
func TestAFailedScanGivesTheRunsProblemWhenThereIsOne(t *testing.T) {
	i := in()
	i.RunStatus = "error"
	if d := Evaluate(Policy{Mode: Enforce}, i); len(d.Reasons) != 1 || d.Reasons[0] != "the scan did not complete" {
		t.Errorf("no problem given: %q", d.Reasons)
	}
	i.RunProblem = "the runner was lost"
	if d := Evaluate(Policy{Mode: Enforce}, i); len(d.Reasons) != 1 || d.Reasons[0] != "the scan did not complete: the runner was lost" {
		t.Errorf("problem given: %q", d.Reasons)
	}
}

// Claim: a policy may block at any severity from 1 to 5, or leave the
// severity out and take the default. Anything outside that is refused.
func TestBlockSeverityIsAcceptedFromOneToFiveOrLeftOut(t *testing.T) {
	for severity, ok := range map[int]bool{-1: false, 0: true, 1: true, 5: true, 6: false} {
		err := Policy{Mode: Enforce, BlockSeverity: severity}.Validate()
		if (err == nil) != ok {
			t.Errorf("block severity %d: %v", severity, err)
		}
	}
}

// Claim: a suppression may apply for exactly 180 days, to the second, and
// not a day more.
func TestASuppressionMayRunForExactlyItsCap(t *testing.T) {
	f := high("aaaaaaaaaaaaaaaa", "k1")
	sup := func(expires string) Policy {
		return Policy{Mode: Enforce, Suppressions: []Suppression{{Fingerprint: f.Fingerprint, Reason: "fix scheduled", ApprovedBy: "security-lead", Expires: expires}}}
	}
	// From midnight on 2026-06-01, the end of 2026-11-27 is 180 days away.
	i := in(f)
	i.Now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if d := Evaluate(sup("2026-11-27"), i); d.Decision != Pass || len(d.Suppressed) != 1 {
		t.Fatalf("exactly at the cap: %+v", d)
	}
	if d := Evaluate(sup("2026-11-28"), i); d.Decision != Fail || len(d.ExpiredSuppressions) != 1 {
		t.Fatalf("a day over the cap: %+v", d)
	}
}

// Claim: a second report of the same flaw at the same severity does not
// rename it. The flaw keeps the title it was first given at its worst.
func TestAnEquallySevereSecondReportDoesNotRenameTheFlaw(t *testing.T) {
	first := Finding{Fingerprint: "aaaaaaaaaaaaaaaa", Correlation: "k1", Title: "first title", Severity: 4, Confirmed: true, Plugin: "persona-swap"}
	second := Finding{Fingerprint: "bbbbbbbbbbbbbbbb", Correlation: "k1", Title: "second title", Severity: 4, Confirmed: true, Plugin: "nuclei"}
	d := Evaluate(Policy{Mode: Enforce}, in(first, second))
	if len(d.Blocking) != 1 || d.Blocking[0].Title != "first title" {
		t.Fatalf("%+v", d.Blocking)
	}
	// A worse report does rename it.
	second.Severity = 5
	d = Evaluate(Policy{Mode: Enforce}, in(first, second))
	if len(d.Blocking) != 1 || d.Blocking[0].Title != "second title" || d.Blocking[0].Severity != 5 {
		t.Fatalf("%+v", d.Blocking)
	}
}
