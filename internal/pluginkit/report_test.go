package pluginkit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Claim: evidence is stored only under a plain file name. A name that could
// climb out of the finding's evidence directory is refused by name, and
// nothing is written or counted.
func TestEvidenceNamesMustBePlainFileNames(t *testing.T) {
	for _, name := range []string{"../escape.txt", "sub/file.txt", "/abs.txt", ".", "..", "", "dir/"} {
		k := offlineKit(t)
		err := k.Report(aFinding(), map[string][]byte{name: []byte("data")})
		if err == nil || !strings.Contains(err.Error(), "plain file name") {
			t.Errorf("evidence name %q should be refused as not a plain file name, got %v", name, err)
		}
		if k.Findings() != 0 || len(findingLines(t, k)) != 0 {
			t.Errorf("evidence name %q: a refused finding was written or counted", name)
		}
		entries, err := os.ReadDir(filepath.Join(k.outDir, "evidence"))
		if err != nil || len(entries) != 0 {
			t.Errorf("evidence name %q: the evidence directory should be empty, got %v (%v)", name, entries, err)
		}
		if _, err := os.Stat(filepath.Join(k.outDir, "escape.txt")); err == nil {
			t.Errorf("evidence name %q escaped the evidence directory", name)
		}
	}
}

// Claim: a finding that does not match the spec is refused, and is neither
// written nor counted.
func TestAFindingThatDoesNotMatchTheSpecIsNotWritten(t *testing.T) {
	k := offlineKit(t)
	f := aFinding()
	f.Severity = 0
	err := k.Report(f, map[string][]byte{"exchange.txt": []byte("data")})
	if err == nil || !strings.Contains(err.Error(), "does not match the spec") {
		t.Fatalf("a finding with severity 0 should be refused, got %v", err)
	}
	if k.Findings() != 0 || len(findingLines(t, k)) != 0 {
		t.Error("a refused finding was written or counted")
	}
	if entries, _ := os.ReadDir(filepath.Join(k.outDir, "evidence")); len(entries) != 0 {
		t.Errorf("a refused finding left evidence behind: %v", entries)
	}
}

// Claim: a finding with evidence is written as one line and counted once,
// and its evidence is stored under the finding's fingerprint.
func TestAFindingWithEvidenceIsWrittenAndCounted(t *testing.T) {
	k := offlineKit(t)
	first := aFinding()
	second := aFinding()
	second.Path = "/debug/env"
	for _, f := range []Finding{first, second} {
		if err := k.Report(f, map[string][]byte{"exchange.txt": []byte("HTTP 200")}); err != nil {
			t.Fatal(err)
		}
	}
	if k.Findings() != 2 {
		t.Errorf("Findings() = %d after two reports, want 2", k.Findings())
	}
	lines := findingLines(t, k)
	if len(lines) != 2 {
		t.Fatalf("findings.jsonl holds %d lines after two reports, want 2", len(lines))
	}
	for i, f := range []Finding{first, second} {
		uid := k.Fingerprint(f)
		info, _ := lines[i]["finding_info"].(map[string]any)
		if info["uid"] != uid {
			t.Errorf("line %d has uid %v, want %s", i, info["uid"], uid)
		}
		got, err := os.ReadFile(filepath.Join(k.outDir, "evidence", uid, "exchange.txt"))
		if err != nil || string(got) != "HTTP 200" {
			t.Errorf("evidence of finding %d = %q: %v", i, got, err)
		}
	}
}

// Claim: a finding lists its evidence files when it has some, and has
// neither an evidence list nor an evidence directory when it has none.
func TestAFindingListsItsEvidenceOnlyWhenItHasSome(t *testing.T) {
	k := offlineKit(t)
	bare := aFinding()
	if err := k.Report(bare, nil); err != nil {
		t.Fatalf("a finding without evidence was refused: %v", err)
	}
	with := aFinding()
	with.Path = "/debug/env"
	if err := k.Report(with, map[string][]byte{"exchange.txt": []byte("x")}); err != nil {
		t.Fatal(err)
	}
	lines := findingLines(t, k)
	if len(lines) != 2 || k.Findings() != 2 {
		t.Fatalf("want 2 findings written and counted, got %d lines, Findings() = %d", len(lines), k.Findings())
	}
	if ev, has := seamlineOf(t, lines[0])["evidence"]; has {
		t.Errorf("a finding without evidence lists evidence: %v", ev)
	}
	if _, err := os.Stat(filepath.Join(k.outDir, "evidence", k.Fingerprint(bare))); !os.IsNotExist(err) {
		t.Errorf("a finding without evidence got an evidence directory (stat: %v)", err)
	}
	ev, _ := seamlineOf(t, lines[1])["evidence"].([]any)
	if len(ev) != 1 || ev[0] != k.Fingerprint(with)+"/exchange.txt" {
		t.Errorf("evidence list = %v, want the one file under the fingerprint", ev)
	}
}

// Claim: the correlation key leads with the CWE when the finding has one and
// names it as the weakness; without a CWE the check name stands in and no
// CWE is claimed.
func TestAFindingIsCorrelatedByItsCWEOrElseItsCheck(t *testing.T) {
	k := offlineKit(t)
	with := aFinding()
	without := aFinding()
	without.CWE = ""
	without.Path = "/debug/env"
	for _, f := range []Finding{with, without} {
		if err := k.Report(f, nil); err != nil {
			t.Fatal(err)
		}
	}
	lines := findingLines(t, k)
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d", len(lines))
	}
	vuln := func(doc map[string]any) map[string]any {
		list, _ := doc["vulnerabilities"].([]any)
		if len(list) != 1 {
			t.Fatalf("want one vulnerability, got %v", doc["vulnerabilities"])
		}
		v, _ := list[0].(map[string]any)
		return v
	}

	if key := seamlineOf(t, lines[0])["correlation_key"]; key != "CWE-200|GET /debug/config|id" {
		t.Errorf("correlation key with a CWE = %v", key)
	}
	cwe, _ := vuln(lines[0])["cwe"].(map[string]any)
	if cwe["uid"] != "CWE-200" || vuln(lines[0])["title"] != "w" {
		t.Errorf("vulnerability with a CWE = %v", vuln(lines[0]))
	}

	if key := seamlineOf(t, lines[1])["correlation_key"]; key != "exposed-config|GET /debug/env|id" {
		t.Errorf("correlation key without a CWE = %v", key)
	}
	if c, has := vuln(lines[1])["cwe"]; has {
		t.Errorf("a finding without a CWE claims one: %v", c)
	}
}

// Claim: a finding line says which job, plugin and persona it came from, and
// whether it was confirmed.
func TestAFindingLineSaysWhereItCameFrom(t *testing.T) {
	k := offlineKit(t)
	if err := k.Report(aFinding(), nil); err != nil {
		t.Fatal(err)
	}
	doc := findingLines(t, k)[0]
	s := seamlineOf(t, doc)
	got, _ := json.Marshal(map[string]any{"job_id": s["job_id"], "plugin": s["plugin"], "profile": s["profile"],
		"endpoint": s["endpoint"], "auth_proof": s["auth_proof"], "confirmed": s["confirmed"], "severity": doc["severity_id"], "resources": doc["resources"]})
	want := `{"auth_proof":{"authenticated":true,"persona":"buyer"},"confirmed":true,` +
		`"endpoint":{"method":"GET","parameter":"id","path":"/debug/config"},"job_id":"job-1",` +
		`"plugin":{"name":"test","version":"1"},"profile":"release-fast","resources":[{"name":"orders-api","type":"application"}],"severity":4}`
	if string(got) != want {
		t.Errorf("finding line says\n%s\nwant\n%s", got, want)
	}
}

// Claim: when a finding's evidence cannot be stored, Report says so and the
// finding is neither written nor counted.
func TestAFindingWhoseEvidenceCannotBeStoredIsNotCounted(t *testing.T) {
	// The finding's evidence directory cannot be made: a file is in its place.
	k := offlineKit(t)
	f := aFinding()
	if err := os.WriteFile(filepath.Join(k.outDir, "evidence", k.Fingerprint(f)), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.Report(f, map[string][]byte{"exchange.txt": []byte("x")}); err == nil {
		t.Error("Report succeeded though the evidence directory could not be made")
	}
	if k.Findings() != 0 || len(findingLines(t, k)) != 0 {
		t.Error("a finding whose evidence directory could not be made was written or counted")
	}

	// The evidence file cannot be written: a directory is in its place.
	k = offlineKit(t)
	if err := os.MkdirAll(filepath.Join(k.outDir, "evidence", k.Fingerprint(f), "exchange.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := k.Report(f, map[string][]byte{"exchange.txt": []byte("x")}); err == nil {
		t.Error("Report succeeded though the evidence file could not be written")
	}
	if k.Findings() != 0 || len(findingLines(t, k)) != 0 {
		t.Error("a finding whose evidence file could not be written was written or counted")
	}
}

// Claim: when the findings file cannot be written, Report says so and does
// not count the finding.
func TestAFindingThatCannotBeWrittenIsNotCounted(t *testing.T) {
	k := offlineKit(t)
	if err := k.out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := k.Report(aFinding(), nil); err == nil {
		t.Error("Report succeeded though the findings file was closed")
	}
	if k.Findings() != 0 {
		t.Errorf("Findings() = %d for a finding that was not written", k.Findings())
	}
}

// Claim: a finding's fingerprint is 32 hex characters, the same each time it
// is asked for, and changes with the app, plugin, check, method, path or
// parameter and with nothing else.
func TestAFingerprintIdentifiesTheFlawNotItsWording(t *testing.T) {
	k := offlineKit(t)
	base := k.Fingerprint(aFinding())
	if len(base) != 32 || strings.Trim(base, "0123456789abcdef") != "" {
		t.Errorf("fingerprint %q is not 32 hex characters", base)
	}
	if base != k.Fingerprint(aFinding()) {
		t.Error("the same finding got two fingerprints")
	}

	same := aFinding()
	same.Title, same.Description, same.Severity, same.Weakness, same.CWE = "other", "other", 2, "other", "CWE-1"
	same.Persona, same.Authenticated, same.Confirmed = "other", false, false
	if got := k.Fingerprint(same); got != base {
		t.Error("the fingerprint changed with a field that is not part of the flaw's identity")
	}

	changes := map[string]func(*Finding){
		"check":     func(f *Finding) { f.Check = "other" },
		"method":    func(f *Finding) { f.Method = "POST" },
		"path":      func(f *Finding) { f.Path = "/other" },
		"parameter": func(f *Finding) { f.Parameter = "other" },
		// Fields are kept apart, so moving text between them is a change.
		"field boundary": func(f *Finding) { f.Method, f.Path = "GET/debug", "/config" },
	}
	for name, change := range changes {
		f := aFinding()
		change(&f)
		if k.Fingerprint(f) == base {
			t.Errorf("the fingerprint did not change with the %s", name)
		}
	}
	k.Plugin.Name = "another"
	if k.Fingerprint(aFinding()) == base {
		t.Error("the fingerprint did not change with the plugin")
	}
	k.Plugin.Name = "test"
	k.Job.Release.App = "billing-api"
	if k.Fingerprint(aFinding()) == base {
		t.Error("the fingerprint did not change with the app")
	}
}

// Claim: Finish writes the summary as one line of JSON to summary.json and
// closes the findings file.
func TestFinishWritesTheSummaryAndClosesTheFindings(t *testing.T) {
	k := offlineKit(t)
	if err := k.Finish(map[string]any{"status": "complete", "requests": 3}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(k.outDir, "summary.json"))
	if err != nil || string(got) != `{"requests":3,"status":"complete"}`+"\n" {
		t.Errorf("summary.json = %q: %v", got, err)
	}
	if err := k.Report(aFinding(), nil); err == nil {
		t.Error("a finding was accepted after Finish closed the outputs")
	}
}

// Claim: a summary that cannot be written is reported, not dropped silently.
func TestFinishReportsASummaryItCannotWrite(t *testing.T) {
	k := offlineKit(t)
	if err := k.Finish(map[string]any{"bad": func() {}}); err == nil {
		t.Error("Finish accepted a summary that is not JSON")
	}
	if _, err := os.Stat(filepath.Join(k.outDir, "summary.json")); !os.IsNotExist(err) {
		t.Errorf("a summary that is not JSON left a file behind (stat: %v)", err)
	}

	k = offlineKit(t)
	if err := os.Mkdir(filepath.Join(k.outDir, "summary.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := k.Finish(map[string]any{"status": "complete"}); err == nil {
		t.Error("Finish succeeded though summary.json could not be written")
	}
}

// Claim: a secret or an address in a finding's title or description is
// replaced with a marker before the finding is stored, for every plugin.
func TestAFindingsTitleAndDescriptionAreRedacted(t *testing.T) {
	k := offlineKit(t)
	f := aFinding()
	f.Title = "Debug page shows password=hunter2-swordfish"
	f.Description = "The page greeted jane.roe@example.test by name."
	if err := k.Report(f, nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(k.outDir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"hunter2-swordfish", "jane.roe@example.test"} {
		if strings.Contains(string(raw), leaked) {
			t.Errorf("findings.jsonl holds %q", leaked)
		}
	}
	if !strings.Contains(string(raw), "Debug page shows") || !strings.Contains(string(raw), "The page greeted") {
		t.Errorf("the rest of the words were lost: %s", raw)
	}
}
