package gate

import (
	"testing"
)

// Claim: an app team cannot take an operation out of authorization testing
// by declaring that nobody may call it. With no allowed persona to prove
// the operation works, no plugin can judge who else gets in, so the
// declaration needs the same approval as widening.
func TestAnOperationOpenToNobodyNeedsApproval(t *testing.T) {
	personas := []string{"admin", "customer"}
	for name, allowed := range map[string][]string{"nobody": {}, "a persona the harness does not have": {"ghost"}} {
		i := in()
		i.Personas = personas
		i.Document = openapi([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "get /admin/users": allowed})
		// A floor rule on the path does not catch it: no forbidden persona is named.
		p := Policy{Mode: Enforce, Floor: []FloorRule{{PathPrefix: "/admin", Only: []string{"admin", "ghost"}}}}
		d := Evaluate(p, i)
		if d.Decision != Review || !d.BlocksRelease || d.Intent.Accepted || len(d.Intent.Untestable) != 1 || d.Intent.Untestable[0] != "GET /admin/users" {
			t.Fatalf("%s: %+v", name, d)
		}
		// It is the same on a first document, with no baseline to compare.
		first := i
		first.Baseline = nil
		if d := Evaluate(p, first); d.Decision != Review || d.Intent.Accepted {
			t.Fatalf("%s, first document: %+v", name, d)
		}
		p.IntentApprovals = []IntentApproval{{DocumentSHA256: d.Intent.DocumentSHA256, ApprovedBy: "security-lead", Reason: "endpoint retired"}}
		if d := Evaluate(p, i); d.Decision != Pass || !d.Intent.Accepted {
			t.Fatalf("%s, approved: %+v", name, d)
		}
	}
	// A declaration that cannot be read is an error, never "nobody".
	i := in()
	i.Document = []byte(`{"paths":{"/admin/users":{"get":{"security":[{"bearer":[]}],"x-seamline-allowed-personas":"*"}}}}`)
	if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Error || d.Intent.Accepted {
		t.Fatalf("malformed: %+v", d)
	}
}
