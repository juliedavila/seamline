package orchestrator_test

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/juliedavila/seamline/internal/gate"
)

// Judging a run again accepts its document as the baseline only after the
// sinks have the new decision. If they do not, the next scan is still judged
// against what was there before.
func TestRejudgingAcceptsNothingUntilTheSinksHaveTheDecision(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hookStatus int
		wantErr    bool
		wantBase   string
	}{
		{"the sinks take it", http.StatusOK, false, "previous"},
		{"a required sink refuses it", http.StatusInternalServerError, true, "first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, "pw-admin-0001")
			r.withGate(t, gate.Policy{Mode: gate.Enforce})
			ctx := context.Background()
			// No approval yet, so the first document is held and not accepted.
			r.orch.Registry.Apps["orders-api"].Gate.IntentApprovals = nil
			rec, err := r.orch.Run(ctx, r.rel)
			if err != nil || rec.Gate == nil || rec.Gate.Intent.Baseline != "first" || rec.Gate.Intent.Accepted {
				t.Fatalf("first run: %+v %v", rec.Gate, err)
			}
			app := r.orch.Registry.Apps["orders-api"]
			app.Gate.IntentApprovals = []gate.IntentApproval{{DocumentSHA256: rec.Gate.Intent.DocumentSHA256, ApprovedBy: "security-lead", Reason: "first document"}}
			r.withSinks(t, tc.hookStatus, false)
			d, _, err := r.orch.Rejudge(ctx, rec, filepath.Join(r.out, rec.RunID), app)
			if (err != nil) != tc.wantErr || d == nil || !d.Intent.Accepted {
				t.Fatalf("rejudge: %+v %v", d, err)
			}
			r.orch.Registry.Sinks = nil
			next, err := r.orch.Run(ctx, r.rel)
			if err != nil || next.Gate.Intent.Baseline != tc.wantBase {
				t.Fatalf("the next run was judged against baseline %q, want %q (%v)", next.Gate.Intent.Baseline, tc.wantBase, err)
			}
		})
	}
}
