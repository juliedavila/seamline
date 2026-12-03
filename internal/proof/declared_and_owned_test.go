package proof

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juliedavila/seamline/internal/plugins/personaswap"
)

// boardsDocDeclaring is boardsDoc with an allowed-personas list on one
// operation.
func boardsDocDeclaring(t *testing.T, path, method string, allowed ...string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(boardsDoc("owner"), &doc); err != nil {
		t.Fatal(err)
	}
	item := doc["paths"].(map[string]any)[path].(map[string]any)
	list := []any{}
	for _, p := range allowed {
		list = append(list, p)
	}
	// Each operation gets its own object: the base document shares one.
	item[method] = map[string]any{"responses": map[string]any{"200": map[string]any{"description": "ok"}}, "x-seamline-allowed-personas": list}
	raw, _ := json.Marshal(doc)
	return raw
}

// Claim: saying which personas may call an operation does not switch off
// the ownership check among them. An app team cannot hide a write flaw by
// adding a declaration that lists every test persona.
func TestADeclarationDoesNotSwitchOffTheOwnershipCheck(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")
	doc := boardsDocDeclaring(t, "/boards/{boardId}", "put", "customer_basic", "customer_other")
	run := runPersonaSwapWithMethods(t, newBoardsApp(true).Handler(), allPersonas, 500, doc, writeMethods, boardIdentities)
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	if confirmed, found := keysOf(t, run.findings)["CWE-639|PUT /boards/{boardId}|boardId"]; !found || !confirmed {
		t.Fatalf("the cross-owner write was not reported once the operation was declared: %v\nskipped: %v", keysOf(t, run.findings), run.summary.Skipped)
	}
}

// Claim: a persona that may read across owners never sends a write, even
// when a declaration leaves it off the list. The persona the declaration
// does leave out, and that is not privileged, is still tested.
func TestAPrivilegedPersonaNeverSendsAWrite(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")
	doc := boardsDocDeclaring(t, "/boards/{boardId}", "put", "customer_basic") // admin and customer_other are left out

	// A correct app refuses customer_other, so the check goes on to the
	// next persona off the list. That is admin, which the app would let
	// through, and which must not be tried.
	app := newBoardsApp(false)
	run := runPersonaSwapWithMethods(t, app.Handler(), allPersonas, 500, doc, writeMethods, boardIdentities)
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	sawOther := false
	for _, w := range app.writes {
		if strings.HasPrefix(w, "admin@") {
			t.Errorf("the privileged persona sent a write: %s", w)
		}
		sawOther = sawOther || strings.HasPrefix(w, "bob@")
	}
	if !sawOther || !strings.Contains(strings.Join(run.summary.Tested, "\n"), "PUT /boards/{boardId} (function-level-access)") {
		t.Errorf("the persona left off the list should still have been tested: writes %v, tested %v", app.writes, run.summary.Tested)
	}

	// And on a flawed app that persona's write is found.
	flawed := runPersonaSwapWithMethods(t, newBoardsApp(true).Handler(), allPersonas, 500, doc, writeMethods, boardIdentities)
	if _, found := keysOf(t, flawed.findings)["CWE-285|PUT /boards/{boardId}|"]; !found {
		t.Errorf("the persona left off the list should have been found: %v", keysOf(t, flawed.findings))
	}
}

// Claim: the ownership check sends a write only as a persona the
// declaration allows. A persona it leaves out is the role check's business,
// and is tried once there, not again on each owner's resource.
func TestTheOwnershipCheckStaysAmongAllowedPersonas(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")
	// Here admin is an ordinary third persona: not privileged, and not on
	// the operation's list.
	var doc map[string]any
	if err := json.Unmarshal(boardsDocDeclaring(t, "/boards/{boardId}", "put", "customer_basic", "customer_other"), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "x-seamline-privileged-personas")
	raw, _ := json.Marshal(doc)
	app := newBoardsApp(false)
	run := runPersonaSwapWithMethods(t, app.Handler(), allPersonas, 500, raw, writeMethods, boardIdentities)
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	for _, w := range app.writes {
		if strings.HasPrefix(w, "admin@") && (strings.HasSuffix(w, "PUT /boards/b-1") || strings.HasSuffix(w, "PUT /boards/b-2")) {
			t.Errorf("a persona the declaration leaves out sent the ownership check's write: %s", w)
		}
	}
	if !strings.Contains(strings.Join(run.summary.Tested, "\n"), "PUT /boards/{boardId} (cross-owner-write)") {
		t.Errorf("the ownership check should have run among the allowed personas: %v", run.summary.Tested)
	}
}

// Claim: an accepted write is only called confirmed when the change can be
// laid at its door. If what the owner reads back changes from one read to
// the next anyway, the finding is reported unconfirmed and says why.
func TestAWriteIsNotConfirmedByAnAnswerThatChangesOnItsOwn(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")
	app := newBoardsApp(true)
	app.jitter = true
	run := runPersonaSwapWithMethods(t, app.Handler(), allPersonas, 500, boardsDoc("owner"), writeMethods, boardIdentities)
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	confirmed, found := keysOf(t, run.findings)["CWE-639|PUT /boards/{boardId}|boardId"]
	if !found || confirmed {
		t.Fatalf("want the write reported and unconfirmed, got found=%v confirmed=%v", found, confirmed)
	}
	for _, f := range run.findings {
		desc := f["finding_info"].(map[string]any)["desc"].(string)
		if strings.Contains(desc, "PUT /boards/{boardId} ") && !strings.Contains(desc, "on its own") {
			t.Errorf("the finding should say why it is unconfirmed: %s", desc)
		}
	}
}
