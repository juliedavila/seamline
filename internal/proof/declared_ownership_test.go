package proof

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/juliedavila/seamline/internal/plugins/personaswap"
)

// boardsApp is the common shape that listings cannot judge: every signed-in
// caller can list and read every board and card, and only a board's owner
// may change it. Boards carry their owner; cards do not, and belong to
// whoever owns their board. With flawed set, two writes skip the check:
//
//	PUT    /boards/{boardId}                 never checks the owner
//	DELETE /boards/{boardId}/cards/{cardId}  never checks the owner
//	DELETE /boards/{boardId}/cards           never checks the owner; empties the list
//
// PUT on a card and DELETE on a board are always correct.
type boardsApp struct {
	flawed bool
	// jitter makes a board read differently every time, as an app with a
	// "last viewed" stamp would.
	jitter bool
	reads  int

	mu     sync.Mutex
	boards map[string]map[string]string // board -> {owner, title}
	cards  map[string]map[string]string // board -> card -> text
	writes []string
}

func newBoardsApp(flawed bool) *boardsApp {
	return &boardsApp{flawed: flawed,
		boards: map[string]map[string]string{
			"b-1": {"owner": "alice@example.test", "title": "alice's board"},
			"b-2": {"owner": "bob@example.test", "title": "bob's board"},
			"b-0": {"owner": "someone-else@example.test", "title": "nobody in this job"},
		},
		cards: map[string]map[string]string{"b-1": {"c-1": "alice's card"}, "b-2": {"c-2": "bob's card"}, "b-0": {}}}
}

func (a *boardsApp) Handler() http.Handler {
	who := map[string]string{"demo-alice": "alice@example.test", "demo-bob": "bob@example.test", "demo-admin": "admin@example.test"}
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	auth := func(next func(w http.ResponseWriter, r *http.Request, user string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			user, ok := who[token]
			if !ok {
				reply(w, http.StatusUnauthorized, map[string]string{"error": "sign in"})
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if r.Method != http.MethodGet {
				a.writes = append(a.writes, user+" "+r.Method+" "+r.URL.Path)
			}
			next(w, r, user)
		}
	}
	// may says whether the caller may change the board.
	may := func(r *http.Request, user string) bool {
		b, ok := a.boards[r.PathValue("boardId")]
		return ok && (b["owner"] == user || user == "admin@example.test")
	}
	refuse := func(w http.ResponseWriter) { reply(w, http.StatusForbidden, map[string]string{"error": "not yours"}) }
	board := func(id string) map[string]string {
		return map[string]string{"boardId": id, "owner": a.boards[id]["owner"], "title": a.boards[id]["title"]}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /boards", auth(func(w http.ResponseWriter, _ *http.Request, _ string) {
		out := []map[string]string{}
		for id := range a.boards {
			out = append(out, board(id))
		}
		sort.Slice(out, func(i, j int) bool { return out[i]["boardId"] < out[j]["boardId"] })
		reply(w, 200, map[string]any{"boards": out})
	}))
	mux.HandleFunc("GET /boards/{boardId}", auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		if _, ok := a.boards[r.PathValue("boardId")]; !ok {
			reply(w, 404, map[string]string{"error": "no such board"})
			return
		}
		out := board(r.PathValue("boardId"))
		if a.jitter {
			a.reads++
			out["viewed"] = fmt.Sprint(a.reads)
		}
		reply(w, 200, out)
	}))
	mux.HandleFunc("PUT /boards/{boardId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if !may(r, user) && !a.flawed {
			refuse(w)
			return
		}
		if b, ok := a.boards[r.PathValue("boardId")]; ok {
			b["title"] = "changed by " + user
		}
		reply(w, 200, board(r.PathValue("boardId")))
	}))
	mux.HandleFunc("DELETE /boards/{boardId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if !may(r, user) {
			refuse(w)
			return
		}
		delete(a.boards, r.PathValue("boardId"))
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /boards/{boardId}/cards", auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		out := []map[string]string{}
		for id := range a.cards[r.PathValue("boardId")] {
			out = append(out, map[string]string{"cardId": id})
		}
		reply(w, 200, out)
	}))
	mux.HandleFunc("DELETE /boards/{boardId}/cards", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if !may(r, user) && !a.flawed {
			refuse(w)
			return
		}
		a.cards[r.PathValue("boardId")] = map[string]string{}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /boards/{boardId}/cards/{cardId}", auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		text, ok := a.cards[r.PathValue("boardId")][r.PathValue("cardId")]
		if !ok {
			reply(w, 404, map[string]string{"error": "no such card"})
			return
		}
		reply(w, 200, map[string]string{"cardId": r.PathValue("cardId"), "text": text})
	}))
	mux.HandleFunc("PUT /boards/{boardId}/cards/{cardId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if !may(r, user) {
			refuse(w)
			return
		}
		a.cards[r.PathValue("boardId")][r.PathValue("cardId")] = "changed by " + user
		reply(w, 200, map[string]string{"cardId": r.PathValue("cardId")})
	}))
	mux.HandleFunc("DELETE /boards/{boardId}/cards/{cardId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if !may(r, user) && !a.flawed {
			refuse(w)
			return
		}
		delete(a.cards[r.PathValue("boardId")], r.PathValue("cardId"))
		w.WriteHeader(http.StatusNoContent)
	}))
	return mux
}

// boardsDoc is the app's document. ownerField is its x-seamline-owner-field;
// empty leaves the declaration out.
func boardsDoc(ownerField string) []byte {
	op := map[string]any{"responses": map[string]any{"200": map[string]any{"description": "ok"}}}
	doc := map[string]any{
		"openapi":                        "3.0.3",
		"info":                           map[string]any{"title": "boards", "version": "1"},
		"security":                       []any{map[string]any{"session": []any{}}},
		"components":                     map[string]any{"securitySchemes": map[string]any{"session": map[string]any{"type": "http", "scheme": "bearer"}}},
		"x-seamline-privileged-personas": []any{"admin"},
		"paths": map[string]any{
			"/boards":                          map[string]any{"get": op},
			"/boards/{boardId}":                map[string]any{"get": op, "put": op, "delete": op},
			"/boards/{boardId}/cards":          map[string]any{"get": op, "delete": op},
			"/boards/{boardId}/cards/{cardId}": map[string]any{"get": op, "put": op, "delete": op},
		},
	}
	if ownerField != "" {
		doc["x-seamline-owner-field"] = ownerField
	}
	raw, _ := json.Marshal(doc)
	return raw
}

var boardIdentities = map[string]string{
	"customer_basic": "alice@example.test",
	"customer_other": "bob@example.test",
	"admin":          "admin@example.test",
}

// Claim: where every caller can list every resource, listings cannot say
// who owns what, and the declared owner field can. With it, a write by a
// persona that is not the owner is tested and a flawed one is found.
func TestDeclaredOwnershipFindsWritesListingsCannotJudge(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")

	// Without the declaration: nothing to swap, and it says so.
	blind := runPersonaSwapWithMethods(t, newBoardsApp(true).Handler(), allPersonas, 500, boardsDoc(""), writeMethods, boardIdentities)
	if blind.err != nil || len(blind.findings) != 0 {
		t.Fatalf("without an owner field: err %v, findings %v", blind.err, keysOf(t, blind.findings))
	}
	if why := skipReason(blind.summary, "PUT /boards/{boardId}"); !strings.Contains(why, "nothing to swap") {
		t.Fatalf("without an owner field the write should be skipped as nothing to swap, got %q", why)
	}

	app := newBoardsApp(true)
	run := runPersonaSwapWithMethods(t, app.Handler(), allPersonas, 500, boardsDoc("owner"), writeMethods, boardIdentities)
	if run.err != nil || run.summary.Partial {
		t.Fatalf("plugin: err %v, partial %v", run.err, run.summary.Partial)
	}
	want := map[string]bool{
		"CWE-639|PUT /boards/{boardId}|boardId": true,
		// Still readable afterwards, but emptied: a changed answer confirms a delete too.
		"CWE-639|DELETE /boards/{boardId}/cards|boardId":         true,
		"CWE-639|DELETE /boards/{boardId}/cards/{cardId}|cardId": true, // the card has no owner of its own; its board's is used
	}
	if got := keysOf(t, run.findings); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("findings:\n got %v\nwant %v", got, want)
	}
	// Reads that everyone is meant to have are not reported.
	for key := range keysOf(t, run.findings) {
		if strings.Contains(key, "|GET ") {
			t.Errorf("a shared read was reported: %s", key)
		}
	}
	// The two correct writes were tested and refused.
	tested := strings.Join(run.summary.Tested, "\n")
	for _, op := range []string{"DELETE /boards/{boardId} (cross-owner-write)", "PUT /boards/{boardId}/cards/{cardId} (cross-owner-write)"} {
		if !strings.Contains(tested, op) {
			t.Errorf("not tested: %s\n%s", op, tested)
		}
	}
	// No write was sent as the owner of the board it names, as the
	// privileged persona, or at the board owned by nobody in this job.
	owners := map[string]string{"b-1": "alice@example.test", "b-2": "bob@example.test"}
	for _, w := range app.writes {
		who, rest, _ := strings.Cut(w, " ")
		boardID := strings.Split(rest, "/")[2]
		if who == "admin@example.test" || owners[boardID] == who || boardID == "b-0" {
			t.Errorf("a write that should not have been sent: %s", w)
		}
	}
	// The finding says how the owner is known.
	desc := run.findings[0]["finding_info"].(map[string]any)["desc"].(string)
	if !strings.Contains(desc, "whose owner field names persona") {
		t.Errorf("finding should say the owner came from the owner field: %s", desc)
	}

	// The fixed app: every write refused, nothing reported, nothing changed.
	fixedApp := newBoardsApp(false)
	fixed := runPersonaSwapWithMethods(t, fixedApp.Handler(), allPersonas, 500, boardsDoc("owner"), writeMethods, boardIdentities)
	if fixed.err != nil || len(fixed.findings) != 0 {
		t.Fatalf("fixed app: err %v, findings %v", fixed.err, keysOf(t, fixed.findings))
	}
	if len(fixedApp.boards) != 3 || fixedApp.boards["b-1"]["title"] != "alice's board" || fixedApp.cards["b-2"]["c-2"] != "bob's card" {
		t.Fatalf("a scan of the fixed app changed its data: %v %v", fixedApp.boards, fixedApp.cards)
	}
	if len(fixedApp.writes) == 0 {
		t.Fatal("the fixed app saw no writes, so nothing was tested")
	}
}

// Claim: an owner field is no use without knowing who each persona is, and
// the summary says so instead of guessing.
func TestDeclaredOwnershipNeedsPersonaIdentities(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")
	app := newBoardsApp(true)
	run := runPersonaSwapWithMethods(t, app.Handler(), allPersonas, 500, boardsDoc("owner"), writeMethods, nil)
	if run.err != nil || len(run.findings) != 0 || len(app.writes) != 0 {
		t.Fatalf("err %v, findings %v, writes %v", run.err, keysOf(t, run.findings), app.writes)
	}
	if why := skipReason(run.summary, "PUT /boards/{boardId}"); !strings.Contains(why, "persona_identities") {
		t.Errorf("the skip should name persona_identities, got %q", why)
	}
}
