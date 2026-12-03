package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juliedavila/seamline/internal/intent"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func openapi(privileged []string, ops map[string][]string) []byte {
	paths := map[string]map[string]any{}
	for key, allowed := range ops {
		method, path, _ := strings.Cut(key, " ")
		op := map[string]any{"security": []any{map[string]any{"bearer": []any{}}}}
		if allowed != nil {
			op[intent.AllowedPersonas] = allowed
		}
		if strings.HasSuffix(path, "?open") {
			path = strings.TrimSuffix(path, "?open")
			delete(op, "security")
		}
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path][method] = op
	}
	raw, _ := json.Marshal(map[string]any{"paths": paths, intent.PrivilegedPersonas: privileged})
	return raw
}

var baseDoc = openapi([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "get /admin/users": {"admin"}})

func high(fp, key string) Finding {
	return Finding{Fingerprint: fp, Correlation: key, Title: "flaw " + key, Severity: 4, Confirmed: true, Plugin: "persona-swap"}
}

func in(findings ...Finding) Input {
	return Input{RunStatus: "complete", Findings: findings, Document: baseDoc, Baseline: baseDoc, Now: now}
}

func TestCleanRunPasses(t *testing.T) {
	d := Evaluate(Policy{Mode: Enforce}, in())
	if d.Decision != Pass || d.BlocksRelease || !d.Intent.Accepted || d.Intent.Baseline != "previous" {
		t.Fatalf("%+v", d)
	}
}

func TestAScanThatCannotBeTrustedIsNeverAPass(t *testing.T) {
	for name, c := range map[string]struct {
		status string
		policy Policy
		want   string
	}{
		"failed run":                 {"error", Policy{Mode: Enforce}, Error},
		"partial run":                {"partial", Policy{Mode: Enforce}, Error},
		"partial run, allowed":       {"partial", Policy{Mode: Enforce, AllowPartial: true}, Pass},
		"unknown status":             {"", Policy{Mode: Enforce}, Error},
		"failed run with allow flag": {"error", Policy{Mode: Enforce, AllowPartial: true}, Error},
	} {
		i := in()
		i.RunStatus = c.status
		if d := Evaluate(c.policy, i); d.Decision != c.want || d.BlocksRelease != (c.want != Pass) {
			t.Errorf("%s: %s blocks=%v", name, d.Decision, d.BlocksRelease)
		}
	}
	// A failed scan with findings is still an error, not a fail: nothing can
	// be concluded from it, including that the findings are all there are.
	i := in(high("aaaaaaaaaaaaaaaa", "k1"))
	i.RunStatus = "error"
	if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Error || len(d.Blocking) != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestFindings(t *testing.T) {
	medium := Finding{Fingerprint: "bbbbbbbbbbbbbbbb", Correlation: "k2", Severity: 3, Confirmed: true, Plugin: "schemathesis"}
	unconfirmed := Finding{Fingerprint: "cccccccccccccccc", Correlation: "k3", Severity: 5, Confirmed: false, Plugin: "nuclei"}

	d := Evaluate(Policy{Mode: Enforce}, in(high("aaaaaaaaaaaaaaaa", "k1"), medium, unconfirmed))
	if d.Decision != Fail || !d.BlocksRelease || len(d.Blocking) != 1 || len(d.Warnings) != 2 {
		t.Fatalf("%+v", d)
	}
	// Below the threshold, or unconfirmed, warns and passes.
	if d := Evaluate(Policy{Mode: Enforce}, in(medium, unconfirmed)); d.Decision != Pass || len(d.Warnings) != 2 {
		t.Fatalf("%+v", d)
	}
	// The threshold is the harness's to set.
	if d := Evaluate(Policy{Mode: Enforce, BlockSeverity: 3}, in(medium)); d.Decision != Fail {
		t.Fatalf("%+v", d)
	}
	// Warn mode reports the same decision and blocks nothing.
	if d := Evaluate(Policy{Mode: Warn}, in(high("aaaaaaaaaaaaaaaa", "k1"))); d.Decision != Fail || d.BlocksRelease {
		t.Fatalf("%+v", d)
	}
	// One flaw seen by two plugins counts once, at its worst.
	second := Finding{Fingerprint: "dddddddddddddddd", Correlation: "k1", Severity: 5, Confirmed: false, Plugin: "nuclei"}
	d = Evaluate(Policy{Mode: Enforce}, in(high("aaaaaaaaaaaaaaaa", "k1"), second))
	if len(d.Blocking) != 1 || d.Blocking[0].Severity != 5 || len(d.Blocking[0].Plugins) != 2 || len(d.Blocking[0].Fingerprints) != 2 {
		t.Fatalf("%+v", d.Blocking)
	}
}

func TestSuppressions(t *testing.T) {
	f := high("aaaaaaaaaaaaaaaa", "k1")
	sup := func(expires string) Policy {
		return Policy{Mode: Enforce, Suppressions: []Suppression{{Fingerprint: f.Fingerprint, Reason: "fix scheduled", ApprovedBy: "security-lead", Expires: expires}}}
	}
	d := Evaluate(sup("2026-06-30"), in(f))
	if d.Decision != Pass || len(d.Suppressed) != 1 || d.Suppressed[0].ApprovedBy != "security-lead" {
		t.Fatalf("active suppression: %+v", d)
	}
	// It applies through its last day and not after.
	if d := Evaluate(sup("2026-06-01"), in(f)); d.Decision != Pass {
		t.Fatalf("last day: %+v", d)
	}
	d = Evaluate(sup("2026-05-31"), in(f))
	if d.Decision != Fail || len(d.ExpiredSuppressions) != 1 || len(d.Suppressed) != 0 {
		t.Fatalf("expired suppression: %+v", d)
	}
	// A suppression that runs for years is ignored.
	if d := Evaluate(sup("2030-01-01"), in(f)); d.Decision != Fail {
		t.Fatalf("over-long suppression: %+v", d)
	}
	// It covers its own fingerprint only.
	if d := Evaluate(sup("2026-06-30"), in(f, high("eeeeeeeeeeeeeeee", "k9"))); d.Decision != Fail || len(d.Blocking) != 1 {
		t.Fatalf("other finding: %+v", d)
	}
}

func TestWideningNeedsApproval(t *testing.T) {
	widened := openapi([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "get /admin/users": {"admin", "support"}})
	i := in()
	i.Document = widened
	d := Evaluate(Policy{Mode: Enforce}, i)
	if d.Decision != Review || !d.BlocksRelease || d.Intent.Accepted || len(d.Intent.Widened) != 1 || d.Intent.Widened[0].Kind != intent.PersonaAdded {
		t.Fatalf("%+v", d)
	}
	// Security approves that exact document.
	approve := Policy{Mode: Enforce, IntentApprovals: []IntentApproval{{DocumentSHA256: d.Intent.DocumentSHA256, ApprovedBy: "security-lead", Reason: "support tooling"}}}
	if d := Evaluate(approve, i); d.Decision != Pass || !d.Intent.Accepted || d.Intent.ApprovedBy != "security-lead" {
		t.Fatalf("approved: %+v", d)
	}
	// The approval does not carry to a different document.
	i.Document = openapi([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "get /admin/users": {"admin", "support", "customer"}})
	if d := Evaluate(approve, i); d.Decision != Review {
		t.Fatalf("approval reused: %+v", d)
	}
	// Narrowing needs nobody.
	i.Document = openapi(nil, map[string][]string{"get /orders": {"customer"}, "get /admin/users": {"admin"}})
	if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Pass || !d.Intent.Accepted {
		t.Fatalf("narrowing: %+v", d)
	}
	// A blocking finding outranks a pending review.
	i.Document = widened
	i.Findings = []Finding{high("aaaaaaaaaaaaaaaa", "k1")}
	if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Fail || d.Intent.Accepted {
		t.Fatalf("fail over review: %+v", d)
	}
}

func TestFirstDeclarationAndNoDocument(t *testing.T) {
	i := in()
	i.Baseline = nil
	if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Pass || d.Intent.Baseline != "first" || !d.Intent.Accepted {
		t.Fatalf("first: %+v", d)
	}
	i.Document = nil
	if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Pass || d.Intent.Baseline != "none" || d.Intent.Accepted {
		t.Fatalf("no document: %+v", d)
	}
	// Floor rules cannot be dodged by sending no document.
	floor := Policy{Mode: Enforce, Floor: []FloorRule{{PathPrefix: "/admin", Only: []string{"admin"}}}}
	if d := Evaluate(floor, i); d.Decision != Error {
		t.Fatalf("no document with floor rules: %+v", d)
	}
	i.Document = []byte("not json")
	if d := Evaluate(Policy{Mode: Enforce}, i); d.Decision != Error {
		t.Fatalf("unreadable document: %+v", d)
	}
}

func TestFloorRules(t *testing.T) {
	floor := Policy{Mode: Enforce, Floor: []FloorRule{
		{PathPrefix: "/admin", Only: []string{"admin"}},
		{PathPrefix: "/", RequireDeclared: true},
	}}
	cases := map[string]struct {
		ops  map[string][]string
		want int
	}{
		"within the floor":              {map[string][]string{"get /admin/users": {"admin"}, "get /orders": {"*"}}, 0},
		"another persona on /admin":     {map[string][]string{"get /admin/users": {"admin", "support"}, "get /orders": {"*"}}, 1},
		"everyone on /admin":            {map[string][]string{"get /admin/users": {"*"}, "get /orders": {"*"}}, 1},
		"undeclared on /admin":          {map[string][]string{"get /admin/users": nil, "get /orders": {"*"}}, 2},
		"no sign-in on /admin":          {map[string][]string{"get /admin/users?open": {"admin"}, "get /orders": {"*"}}, 1},
		"undeclared elsewhere":          {map[string][]string{"get /admin/users": {"admin"}, "post /orders": nil}, 1},
		"/administrators is not /admin": {map[string][]string{"get /administrators": {"*"}}, 0},
		"case does not dodge the rule":  {map[string][]string{"get /Admin/users": {"*"}}, 1},
	}
	for name, c := range cases {
		i := in()
		i.Document, i.Baseline = openapi([]string{"admin"}, c.ops), nil
		d := Evaluate(floor, i)
		if len(d.Intent.Floor) != c.want || (c.want > 0) != (d.Decision == Fail) || (c.want > 0 && d.Intent.Accepted) {
			t.Errorf("%s: %d violations %+v, decision %s", name, len(d.Intent.Floor), d.Intent.Floor, d.Decision)
		}
	}
	// An approval covers widening, never the floor.
	i := in()
	i.Document = openapi([]string{"admin"}, map[string][]string{"get /orders": {"*"}, "get /admin/users": {"admin", "support"}})
	sum := Evaluate(floor, i).Intent.DocumentSHA256
	floor.IntentApprovals = []IntentApproval{{DocumentSHA256: sum, ApprovedBy: "security-lead", Reason: "x"}}
	if d := Evaluate(floor, i); d.Decision != Fail || d.Intent.Accepted {
		t.Fatalf("approval overrode a floor rule: %+v", d)
	}
}

func TestPolicyValidation(t *testing.T) {
	good := Policy{Mode: Enforce, BlockSeverity: 4,
		Floor:           []FloorRule{{PathPrefix: "/admin", Only: []string{"admin"}}},
		Suppressions:    []Suppression{{Fingerprint: "aaaaaaaaaaaaaaaa", Reason: "r", ApprovedBy: "a", Expires: "2026-07-01"}},
		IntentApprovals: []IntentApproval{{DocumentSHA256: strings.Repeat("a", 64), ApprovedBy: "a", Reason: "r"}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Policy){
		"no mode":                      func(p *Policy) { p.Mode = "" },
		"mode off":                     func(p *Policy) { p.Mode = "off" },
		"severity out of range":        func(p *Policy) { p.BlockSeverity = 9 },
		"floor rule that does nothing": func(p *Policy) { p.Floor = []FloorRule{{PathPrefix: "/x"}} },
		"floor rule allowing everyone": func(p *Policy) { p.Floor = []FloorRule{{PathPrefix: "/x", Only: []string{"*"}}} },
		"suppression without approver": func(p *Policy) { p.Suppressions[0].ApprovedBy = "" },
		"suppression without expiry":   func(p *Policy) { p.Suppressions[0].Expires = "" },
		"suppression without reason":   func(p *Policy) { p.Suppressions[0].Reason = "" },
		"approval without approver":    func(p *Policy) { p.IntentApprovals[0].ApprovedBy = "" },
	} {
		raw, _ := json.Marshal(good)
		var p Policy
		_ = json.Unmarshal(raw, &p)
		mutate(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStoreAndReadFindings(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if b, err := s.Baseline("orders-api", "staging"); err != nil || b != nil {
		t.Fatalf("empty store: %v %v", b, err)
	}
	if err := s.Accept("orders-api", "staging", baseDoc); err != nil {
		t.Fatal(err)
	}
	if b, _ := s.Baseline("orders-api", "staging"); string(b) != string(baseDoc) {
		t.Fatal("baseline did not round-trip")
	}
	if b, _ := s.Baseline("orders-api", "qa"); b != nil {
		t.Fatal("baseline leaked across environments")
	}
	for _, bad := range []string{"../etc", "a/b", "", ".hidden"} {
		if err := s.Accept(bad, "staging", baseDoc); err == nil {
			t.Errorf("app name %q accepted", bad)
		}
	}

	example, err := os.ReadFile("../../spec/examples/finding.json")
	if err != nil {
		t.Fatal(err)
	}
	var compact map[string]any
	_ = json.Unmarshal(example, &compact)
	line, _ := json.Marshal(compact)
	file := filepath.Join(t.TempDir(), "findings.jsonl")
	_ = os.WriteFile(file, append(line, '\n'), 0o644)
	fs, err := ReadFindings(file)
	if err != nil || len(fs) != 1 || fs[0].Severity != 4 || !fs[0].Confirmed || fs[0].Plugin != "persona-swap" ||
		fs[0].Correlation != "CWE-639|GET /orders/{id}|id" || fs[0].Fingerprint == "" {
		t.Fatalf("%+v %v", fs, err)
	}
}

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
