// Package gate decides what a scan run means for a release.
//
// The decision is made from the harness's own policy. The scanned
// repository cannot set the mode, suppress a finding, approve its own
// widened access or relax a floor rule.
package gate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/juliedavila/seamline/internal/intent"
)

// Decisions, from best to worst.
const (
	Pass   = "pass"   // nothing stands in the way of the release
	Review = "review" // the app widened who may reach something; security must approve
	Fail   = "fail"   // a blocking finding or a broken floor rule
	Error  = "error"  // the scan cannot be trusted, so nothing can be concluded
)

// Modes.
const (
	Enforce = "enforce" // anything but a pass blocks the release
	Warn    = "warn"    // the decision is reported and nothing is blocked
)

// Suppression accepts one finding for a limited time.
type Suppression struct {
	// Fingerprint is the finding's finding_info.uid.
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
	ApprovedBy  string `json:"approved_by"`
	// Expires is a date, YYYY-MM-DD. The suppression stops applying at the
	// end of that day (UTC).
	Expires string `json:"expires"`
}

// IntentApproval is security's approval of one exact OpenAPI document whose
// declared access is wider than the last accepted one.
type IntentApproval struct {
	DocumentSHA256 string `json:"document_sha256"`
	ApprovedBy     string `json:"approved_by"`
	Reason         string `json:"reason"`
}

// FloorRule is a rule no app declaration can override.
type FloorRule struct {
	// PathPrefix selects operations whose path is the prefix or lies under it.
	PathPrefix string `json:"path_prefix"`
	// Only lists the personas that may ever be allowed on those operations.
	// An operation that is undeclared, open to "*", open without sign-in, or
	// allows anyone else breaks the rule.
	Only []string `json:"only,omitempty"`
	// RequireDeclared makes an authenticated operation with no declaration
	// break the rule.
	RequireDeclared bool `json:"require_declared,omitempty"`
}

// Policy is one app's gate policy, held in the harness registry.
type Policy struct {
	Mode string `json:"mode"`
	// BlockSeverity is the lowest OCSF severity (1 informational to 5
	// critical) that blocks a release. Default 4, high.
	BlockSeverity   int              `json:"block_severity,omitempty"`
	Floor           []FloorRule      `json:"floor,omitempty"`
	Suppressions    []Suppression    `json:"suppressions,omitempty"`
	IntentApprovals []IntentApproval `json:"intent_approvals,omitempty"`
}

// MaxSuppressionDays is the longest a suppression may run from today.
const MaxSuppressionDays = 180

// Validate reports the first problem in the policy.
func (p Policy) Validate() error {
	if p.Mode != Enforce && p.Mode != Warn {
		return errors.New(`gate: mode must be "enforce" or "warn"`)
	}
	if p.BlockSeverity < 0 || p.BlockSeverity > 5 {
		return errors.New("gate: block_severity must be between 1 and 5")
	}
	if err := validateFloor(p.Floor); err != nil {
		return err
	}
	if err := validateSuppressions(p.Suppressions); err != nil {
		return err
	}
	for _, a := range p.IntentApprovals {
		if len(a.DocumentSHA256) != 64 || a.ApprovedBy == "" || a.Reason == "" {
			return errors.New("gate: an intent approval needs the document's SHA-256, an approver and a reason")
		}
	}
	return nil
}

// validateFloor reports the first floor rule that is malformed or does nothing.
func validateFloor(rules []FloorRule) error {
	for _, r := range rules {
		if !strings.HasPrefix(r.PathPrefix, "/") {
			return fmt.Errorf("gate: floor rule path prefix %q must start with /", r.PathPrefix)
		}
		if len(r.Only) == 0 && !r.RequireDeclared {
			return fmt.Errorf("gate: floor rule for %s does nothing", r.PathPrefix)
		}
		for _, persona := range r.Only {
			if persona == intent.Any {
				return fmt.Errorf(`gate: floor rule for %s cannot list "*"`, r.PathPrefix)
			}
		}
	}
	return nil
}

// validateSuppressions reports the first suppression that lacks a
// fingerprint, a reason, an approver or an expiry date.
func validateSuppressions(all []Suppression) error {
	for _, s := range all {
		if len(s.Fingerprint) < 16 || s.Reason == "" || s.ApprovedBy == "" {
			return errors.New("gate: a suppression needs a fingerprint, a reason and an approver")
		}
		if _, err := time.Parse("2006-01-02", s.Expires); err != nil {
			return fmt.Errorf("gate: suppression %s needs an expiry date (YYYY-MM-DD)", s.Fingerprint)
		}
	}
	return nil
}

// Finding is the part of a finding the gate reads.
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	Correlation string `json:"correlation_key"`
	Title       string `json:"title"`
	Severity    int    `json:"severity"`
	Confirmed   bool   `json:"confirmed"`
	Plugin      string `json:"plugin"`
}

// Flaw is one weakness, however many plugins reported it.
type Flaw struct {
	Correlation  string   `json:"correlation_key"`
	Title        string   `json:"title"`
	Severity     int      `json:"severity"`
	Confirmed    bool     `json:"confirmed"`
	Plugins      []string `json:"plugins"`
	Fingerprints []string `json:"fingerprints"`
	// FirstSeen is the run that first reported this flaw for the app and
	// environment, and New says that run is this one. They let a reader
	// tell a regression from the backlog.
	FirstSeen Seen `json:"first_seen"`
	New       bool `json:"new"`
}

// Seen names a run: the first one in which a flaw was reported.
type Seen struct {
	RunID  string `json:"run_id"`
	Commit string `json:"commit"`
	At     string `json:"at"`
}

// Suppressed is a finding a suppression set aside.
type Suppressed struct {
	Finding
	Reason     string `json:"reason"`
	ApprovedBy string `json:"approved_by"`
	Expires    string `json:"expires"`
}

// FloorViolation is one operation breaking one floor rule.
type FloorViolation struct {
	Rule      string `json:"rule"`
	Operation string `json:"operation"`
	Problem   string `json:"problem"`
}

// IntentResult is what the gate concluded about declared access.
type IntentResult struct {
	DocumentSHA256 string `json:"document_sha256,omitempty"`
	BaselineSHA256 string `json:"baseline_sha256,omitempty"`
	// Baseline says what the document was compared with: "previous" (the
	// last accepted document), "first" (none existed) or "none" (the release
	// had no document).
	Baseline      string          `json:"baseline"`
	Widened       []intent.Change `json:"widened"`
	NewOperations []string        `json:"new_operations"`
	Undeclared    []string        `json:"undeclared"`
	// Untestable lists authenticated operations declared open to no persona
	// the harness has, so no plugin can test who else gets in. Like
	// widening, they need an approval.
	Untestable []string         `json:"untestable"`
	ApprovedBy string           `json:"approved_by,omitempty"`
	Floor      []FloorViolation `json:"floor_violations"`
	// Accepted says this document may become the next baseline.
	Accepted bool `json:"accepted"`
}

// Decision is the gate's answer for one run.
type Decision struct {
	Decision string `json:"decision"`
	Mode     string `json:"mode"`
	// BlocksRelease is true when the mode is enforce and the decision is
	// anything but a pass.
	BlocksRelease bool     `json:"blocks_release"`
	Reasons       []string `json:"reasons"`
	// Blocking flaws are at or above the blocking severity and confirmed.
	Blocking []Flaw `json:"blocking"`
	// Warnings are below the blocking severity, or unconfirmed.
	Warnings   []Flaw       `json:"warnings"`
	Suppressed []Suppressed `json:"suppressed"`
	// ExpiredSuppressions no longer apply; their findings count again.
	ExpiredSuppressions []Suppression `json:"expired_suppressions"`
	// UntestedPlugins ran, finished, and report that they tested no
	// operation at all.
	UntestedPlugins []string     `json:"untested_plugins"`
	Intent          IntentResult `json:"intent"`
}

// Input is everything the gate looks at.
type Input struct {
	// RunStatus is the run's own status: complete, partial or error.
	RunStatus  string
	RunProblem string
	Findings   []Finding
	// Document is the release's OpenAPI document, or nil.
	Document []byte
	// Baseline is the last accepted OpenAPI document for this app and
	// environment, or nil when there is none.
	Baseline []byte
	// Personas are the app's test identities. The gate uses them to spot an
	// operation whose declaration names nobody the harness can sign in as.
	Personas []string
	// Untested names the plugins whose summary says they tested no
	// operation. A scan that exercised nothing is not a pass.
	Untested []string
	// Run is the run being judged, and Known is the first run that reported
	// each flaw so far, by correlation key.
	Run   Seen
	Known map[string]Seen
	Now   time.Time
}

// Evaluate applies a policy to a run.
func Evaluate(p Policy, in Input) Decision {
	d := Decision{Mode: p.Mode, Reasons: []string{}, Blocking: []Flaw{}, Warnings: []Flaw{},
		Suppressed: []Suppressed{}, ExpiredSuppressions: []Suppression{}, UntestedPlugins: []string{},
		Intent: IntentResult{Baseline: "none", Widened: []intent.Change{}, NewOperations: []string{}, Undeclared: []string{}, Untestable: []string{}, Floor: []FloorViolation{}}}
	threshold := p.BlockSeverity
	if threshold == 0 {
		threshold = 4
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}

	// 1. Can the scan be trusted at all?
	untrusted := scanProblem(in)
	// 2. Findings, after suppressions.
	d.weighFindings(in, d.activeSuppressions(p.Suppressions, in.Now), threshold)
	// 3. Declared access: floor rules, then widening.
	intentProblem := d.checkIntent(p, in)
	// An operation nobody can be signed in to reach is not tested at all.
	// Declaring one is the app team's to do and security's to approve, the
	// same as widening: otherwise an empty list would switch a check off.
	unapproved := len(d.Intent.Widened)+len(d.Intent.Untestable) > 0 && d.Intent.ApprovedBy == ""
	// An approval covers widening. It never covers a floor rule: only the
	// harness can change the floor.
	// A first document has nothing to be compared with, so someone has to
	// read it once. Otherwise losing the stored baseline (an empty volume, a
	// different working directory) would quietly accept whatever came next.
	firstUnapproved := d.Intent.Baseline == "first" && d.Intent.ApprovedBy == ""
	// A document becomes the baseline only when the scan that tested the
	// release can be trusted.
	d.Intent.Accepted = in.Document != nil && untrusted == "" && intentProblem == "" && !unapproved && !firstUnapproved && len(d.Intent.Floor) == 0

	d.UntestedPlugins = append(d.UntestedPlugins, in.Untested...)
	sort.Strings(d.UntestedPlugins)

	// 4. The decision: the worst of what was found.
	d.decide(untrusted, intentProblem, unapproved, firstUnapproved)
	d.explain(threshold, unapproved, firstUnapproved)
	d.BlocksRelease = p.Mode == Enforce && d.Decision != Pass
	return d
}

// decide sets the decision to the worst of what was found. When the scan or
// the declared access could not be judged, it gives that as the reason.
func (d *Decision) decide(untrusted, intentProblem string, unapproved, firstUnapproved bool) {
	switch {
	case untrusted != "":
		d.Decision = Error
		d.Reasons = append(d.Reasons, untrusted)
	case intentProblem != "":
		d.Decision = Error
		d.Reasons = append(d.Reasons, intentProblem)
	case len(d.Intent.Floor) > 0 || len(d.Blocking) > 0:
		d.Decision = Fail
	case unapproved, firstUnapproved, len(d.UntestedPlugins) > 0:
		d.Decision = Review
	default:
		d.Decision = Pass
	}
}

// scanProblem says why the scan cannot be trusted, or nothing if it can.
func scanProblem(in Input) string {
	switch in.RunStatus {
	case "complete":
		return ""
	case "partial":
		return "the scan stopped early, so its coverage is incomplete"
	}
	problem := "the scan did not complete"
	if in.RunProblem != "" {
		problem += ": " + in.RunProblem
	}
	return problem
}

// activeSuppressions returns the suppressions that apply now, by
// fingerprint, and records the ones that do not.
func (d *Decision) activeSuppressions(all []Suppression, now time.Time) map[string]Suppression {
	active := map[string]Suppression{}
	for _, s := range all {
		expires, err := time.Parse("2006-01-02", s.Expires)
		switch {
		case err != nil || !now.Before(expires.Add(24*time.Hour)):
			d.ExpiredSuppressions = append(d.ExpiredSuppressions, s)
		// A suppression applies through the end of its expiry date, so
		// that is where its length is measured to.
		case expires.Add(24*time.Hour).Sub(now) > MaxSuppressionDays*24*time.Hour:
			// A suppression that runs too long is treated as not there.
			d.ExpiredSuppressions = append(d.ExpiredSuppressions, s)
			d.Reasons = append(d.Reasons, fmt.Sprintf("suppression %s is ignored: it runs more than %d days", s.Fingerprint, MaxSuppressionDays))
		default:
			active[s.Fingerprint] = s
		}
	}
	return active
}

// weighFindings sets aside the suppressed findings, groups the rest into
// flaws, and sorts each flaw into blocking or warning.
func (d *Decision) weighFindings(in Input, active map[string]Suppression, threshold int) {
	flaws := map[string]*Flaw{}
	for _, f := range in.Findings {
		if s, ok := active[f.Fingerprint]; ok {
			d.Suppressed = append(d.Suppressed, Suppressed{Finding: f, Reason: s.Reason, ApprovedBy: s.ApprovedBy, Expires: s.Expires})
			continue
		}
		key := f.Correlation
		if key == "" {
			key = f.Fingerprint
		}
		fl := flaws[key]
		if fl == nil {
			fl = &Flaw{Correlation: key, Title: f.Title}
			flaws[key] = fl
		}
		// One flaw seen by several plugins takes the worst view of it.
		if f.Severity > fl.Severity {
			fl.Severity, fl.Title = f.Severity, f.Title
		}
		fl.Confirmed = fl.Confirmed || f.Confirmed
		if !contains(fl.Plugins, f.Plugin) {
			fl.Plugins = append(fl.Plugins, f.Plugin)
		}
		fl.Fingerprints = append(fl.Fingerprints, f.Fingerprint)
	}
	keys := make([]string, 0, len(flaws))
	for k := range flaws {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fl := *flaws[k]
		sort.Strings(fl.Plugins)
		if first, ok := in.Known[k]; ok && first.RunID != in.Run.RunID {
			fl.FirstSeen = first
		} else {
			fl.FirstSeen, fl.New = in.Run, true
		}
		if fl.Severity >= threshold && fl.Confirmed {
			d.Blocking = append(d.Blocking, fl)
		} else {
			d.Warnings = append(d.Warnings, fl)
		}
	}
}

// checkIntent compares the release's OpenAPI document with the floor rules
// and with the stored baseline. It returns why that could not be done, or
// nothing.
func (d *Decision) checkIntent(p Policy, in Input) string {
	if in.Document == nil {
		if len(p.Floor) > 0 {
			return "the policy has floor rules but the release came with no OpenAPI document to check them against"
		}
		return ""
	}
	doc, err := intent.Parse(in.Document)
	if err != nil {
		return err.Error()
	}
	problem := ""
	d.Intent.DocumentSHA256 = doc.SHA256
	d.Intent.Undeclared = append(d.Intent.Undeclared, doc.Undeclared()...)
	d.Intent.Untestable = append(d.Intent.Untestable, doc.Untestable(in.Personas)...)
	d.Intent.Floor = append(d.Intent.Floor, floorViolations(p.Floor, doc)...)
	d.Intent.Baseline = "first"
	if in.Baseline != nil {
		base, err := intent.Parse(in.Baseline)
		if err != nil {
			problem = "the stored baseline cannot be read: " + err.Error()
		} else {
			d.Intent.Baseline, d.Intent.BaselineSHA256 = "previous", base.SHA256
			diff := intent.Compare(base, doc)
			d.Intent.Widened, d.Intent.NewOperations = diff.Widened, diff.NewOperations
		}
	}
	for _, a := range p.IntentApprovals {
		if a.DocumentSHA256 == doc.SHA256 {
			d.Intent.ApprovedBy = a.ApprovedBy
		}
	}
	return problem
}

// explain adds the reasons behind the decision, in a fixed order.
func (d *Decision) explain(threshold int, unapproved, firstUnapproved bool) {
	if n := len(d.Blocking); n > 0 {
		d.Reasons = append(d.Reasons, fmt.Sprintf("%d confirmed flaw(s) at or above severity %d", n, threshold))
	}
	if n := len(d.Intent.Floor); n > 0 {
		d.Reasons = append(d.Reasons, fmt.Sprintf("%d floor rule violation(s)", n))
	}
	for _, name := range d.UntestedPlugins {
		// No approval clears this: the way out is to give the plugin
		// something to test, or to take it out of the profile.
		d.Reasons = append(d.Reasons, fmt.Sprintf("plugin %s ran and tested no operation, so this scan says nothing about what it checks; see operations_skipped in its summary", name))
	}
	if n := len(d.Intent.Untestable); n > 0 && d.Intent.ApprovedBy == "" {
		d.Reasons = append(d.Reasons, fmt.Sprintf("%d operation(s) are declared open to no test persona, so their access control was not tested; security must approve document %s", n, d.Intent.DocumentSHA256))
	} else if n > 0 {
		d.Reasons = append(d.Reasons, fmt.Sprintf("%d operation(s) declared open to no test persona were not tested, approved by %s", n, d.Intent.ApprovedBy))
	}
	switch {
	case len(d.Intent.Widened) == 0:
	case unapproved:
		d.Reasons = append(d.Reasons, fmt.Sprintf("the release widens declared access in %d place(s); security must approve document %s", len(d.Intent.Widened), d.Intent.DocumentSHA256))
	case len(d.Intent.Widened) > 0:
		d.Reasons = append(d.Reasons, fmt.Sprintf("widened access in %d place(s), approved by %s", len(d.Intent.Widened), d.Intent.ApprovedBy))
	}
	switch {
	case firstUnapproved:
		d.Reasons = append(d.Reasons, fmt.Sprintf("no accepted OpenAPI document is stored for this app and environment, so there is nothing to compare this one with; security must approve document %s", d.Intent.DocumentSHA256))
	case d.Intent.Baseline == "first":
		d.Reasons = append(d.Reasons, fmt.Sprintf("first declaration for this app and environment, approved by %s", d.Intent.ApprovedBy))
	}
	if n := len(d.ExpiredSuppressions); n > 0 {
		d.Reasons = append(d.Reasons, fmt.Sprintf("%d suppression(s) no longer apply", n))
	}
}

// floorViolations lists every operation that breaks a floor rule, rule by
// rule and, within a rule, in the order of the operations' names.
func floorViolations(rules []FloorRule, doc intent.Document) []FloorViolation {
	var out []FloorViolation
	names := make([]string, 0, len(doc.Operations))
	for name := range doc.Operations {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, rule := range rules {
		label := rule.PathPrefix
		for _, name := range names {
			op := doc.Operations[name]
			path := name[strings.IndexByte(name, ' ')+1:]
			if !underPrefix(path, rule.PathPrefix) {
				continue
			}
			for _, problem := range floorProblems(rule, op) {
				out = append(out, FloorViolation{Rule: label, Operation: name, Problem: problem})
			}
		}
	}
	return out
}

// floorProblems says how one operation under a rule's path prefix breaks
// the rule.
func floorProblems(rule FloorRule, op intent.Operation) []string {
	var out []string
	if rule.RequireDeclared && op.Authenticated && !op.Declared {
		out = append(out, "does not declare who may call it")
	}
	if len(rule.Only) == 0 {
		return out
	}
	switch {
	case !op.Authenticated:
		out = append(out, "requires no sign-in")
	case !op.Declared:
		if !rule.RequireDeclared { // otherwise already reported above
			out = append(out, "does not declare who may call it")
		}
	default:
		for _, persona := range op.Allowed {
			if !contains(rule.Only, persona) {
				out = append(out, fmt.Sprintf("allows %q; only %s may ever be allowed", persona, strings.Join(rule.Only, ", ")))
			}
		}
	}
	return out
}

// underPrefix matches on path segments, case-insensitively: "/admin" covers
// "/admin" and "/admin/users" but not "/administrators".
func underPrefix(path, prefix string) bool {
	path, prefix = strings.ToLower(path), strings.ToLower(strings.TrimRight(prefix, "/"))
	return prefix == "" || path == prefix || strings.HasPrefix(path, prefix+"/")
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ReadFindings reads the gate's view of each finding in a findings file.
func ReadFindings(file string) ([]Finding, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 8<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		// Read into a map and take each field by its exact name. That is
		// how the validator read the line before it was accepted. Decoding
		// into a struct matches names without regard to case, so a second
		// key such as "Severity_ID" would override the one that was checked.
		var doc map[string]any
		if err := json.Unmarshal(sc.Bytes(), &doc); err != nil {
			return nil, fmt.Errorf("findings file: %w", err)
		}
		info, _ := doc["finding_info"].(map[string]any)
		unmapped, _ := doc["unmapped"].(map[string]any)
		seam, _ := unmapped["seamline"].(map[string]any)
		plugin, _ := seam["plugin"].(map[string]any)
		str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
		severity, _ := doc["severity_id"].(float64)
		confirmed, _ := seam["confirmed"].(bool)
		out = append(out, Finding{Fingerprint: str(info, "uid"), Correlation: str(seam, "correlation_key"), Title: str(info, "title"),
			Severity: int(severity), Confirmed: confirmed, Plugin: str(plugin, "name")})
	}
	return out, sc.Err()
}

// Store keeps the last accepted OpenAPI document per app and environment.
// It belongs to the harness: a pipeline cannot choose what its release is
// compared with by leaving a file out.
type Store struct{ Dir string }

func (s Store) file(app, env string) (string, error) {
	for _, part := range []string{app, env} {
		if part == "" || strings.ContainsAny(part, `/\`) || strings.HasPrefix(part, ".") {
			return "", fmt.Errorf("%q cannot be used as a state directory name", part)
		}
	}
	return filepath.Join(s.Dir, app, env, "intent-baseline.json"), nil
}

// Known returns the first run that reported each flaw for the app and
// environment, by correlation key. It is empty when nothing is stored.
func (s Store) Known(app, env string) (map[string]Seen, error) {
	file, err := s.file(app, env)
	if err != nil {
		return nil, err
	}
	known := map[string]Seen{}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "flaws-first-seen.json"))
	if errors.Is(err, os.ErrNotExist) {
		return known, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &known); err != nil {
		return nil, fmt.Errorf("flaws-first-seen.json: %w", err)
	}
	return known, nil
}

// Remember records the first sighting of every flaw in a decision that is
// not stored yet. An earlier sighting is never overwritten.
func (s Store) Remember(app, env string, d Decision) error {
	known, err := s.Known(app, env)
	if err != nil {
		return err
	}
	added := false
	for _, list := range [][]Flaw{d.Blocking, d.Warnings} {
		for _, fl := range list {
			if _, ok := known[fl.Correlation]; !ok {
				known[fl.Correlation], added = fl.FirstSeen, true
			}
		}
	}
	if !added {
		return nil
	}
	file, _ := s.file(app, env)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(known, "", "  ")
	if err != nil {
		return err
	}
	out := filepath.Join(filepath.Dir(file), "flaws-first-seen.json")
	if err := os.WriteFile(out+".tmp", append(raw, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(out+".tmp", out)
}

// Baseline returns the stored document, or nil when there is none.
func (s Store) Baseline(app, env string) ([]byte, error) {
	file, err := s.file(app, env)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// Accept stores a document as the new baseline.
func (s Store) Accept(app, env string, doc []byte) error {
	file, err := s.file(app, env)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, doc, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}
