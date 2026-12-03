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
	"github.com/juliedavila/seamline/internal/spec"
)

// notesApp is an API of nested resources with writes: projects, each with
// notes. It is built to be scanned, with these flaws when flawed is set:
//
//	GET    /projects/{projectId}/notes/{noteId}  never checks the owner
//	PUT    /projects/{projectId}/notes/{noteId}  never checks the owner
//	DELETE /projects/{projectId}                 never checks the owner
//	POST   /projects/{projectId}/touch           never checks the owner, changes nothing
//	POST   /admin/reindex                        open to any signed-in caller
//
// With flawed unset every one of them refuses a caller who is not the owner.
type notesApp struct {
	flawed bool

	mu       sync.Mutex
	projects map[string]string            // project -> owner
	notes    map[string]map[string]string // project -> note -> text
	writes   []string                     // every write that arrived, as "who METHOD path"
}

func newNotesApp(flawed bool) *notesApp {
	return &notesApp{flawed: flawed,
		projects: map[string]string{"p-alice": "alice", "p-bob": "bob"},
		notes: map[string]map[string]string{
			"p-alice": {"n-1": "alice's first note"},
			"p-bob":   {"n-7": "bob's first note"},
		}}
}

func (a *notesApp) Handler() http.Handler {
	who := map[string]string{"demo-alice": "alice", "demo-bob": "bob", "demo-admin": "admin"}
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	// auth names the caller, records writes, and holds the lock.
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
	// mine says whether the caller may touch the project; admin may.
	mine := func(r *http.Request, user string) (exists, allowed bool) {
		owner, ok := a.projects[r.PathValue("projectId")]
		return ok, ok && (owner == user || user == "admin")
	}
	refuse := func(w http.ResponseWriter) { reply(w, http.StatusForbidden, map[string]string{"error": "not yours"}) }
	missing := func(w http.ResponseWriter) {
		reply(w, http.StatusNotFound, map[string]string{"error": "no such thing"})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /whoami", auth(func(w http.ResponseWriter, _ *http.Request, user string) {
		reply(w, 200, map[string]string{"name": user})
	}))
	// The listing is wrapped under the resource's own name, with a count.
	mux.HandleFunc("GET /projects", auth(func(w http.ResponseWriter, _ *http.Request, user string) {
		out := []map[string]string{}
		for id, owner := range a.projects {
			if owner == user {
				out = append(out, map[string]string{"projectId": id})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i]["projectId"] < out[j]["projectId"] })
		reply(w, 200, map[string]any{"count": len(out), "projects": out})
	}))
	mux.HandleFunc("GET /projects/{projectId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if _, ok := mine(r, user); !ok {
			missing(w)
			return
		}
		reply(w, 200, map[string]string{"projectId": r.PathValue("projectId"), "owner": user})
	}))
	mux.HandleFunc("GET /projects/{projectId}/notes", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if _, ok := mine(r, user); !ok {
			missing(w)
			return
		}
		out := []map[string]string{}
		for id := range a.notes[r.PathValue("projectId")] {
			out = append(out, map[string]string{"noteId": id})
		}
		reply(w, 200, out)
	}))
	mux.HandleFunc("GET /projects/{projectId}/notes/{noteId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if _, ok := mine(r, user); !ok && !a.flawed {
			missing(w)
			return
		}
		text, ok := a.notes[r.PathValue("projectId")][r.PathValue("noteId")]
		if !ok {
			missing(w)
			return
		}
		reply(w, 200, map[string]string{"noteId": r.PathValue("noteId"), "text": text})
	}))
	mux.HandleFunc("PUT /projects/{projectId}/notes/{noteId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if _, ok := mine(r, user); !ok && !a.flawed {
			refuse(w)
			return
		}
		var in struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if notes, ok := a.notes[r.PathValue("projectId")]; ok {
			notes[r.PathValue("noteId")] = in.Text
		}
		reply(w, 200, map[string]string{"noteId": r.PathValue("noteId"), "text": in.Text})
	}))
	// Checks its body before it checks the caller, so an empty write says
	// nothing about who may call it.
	mux.HandleFunc("PATCH /projects/{projectId}", auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		reply(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
	}))
	mux.HandleFunc("POST /projects/{projectId}/touch", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if _, ok := mine(r, user); !ok && !a.flawed {
			refuse(w)
			return
		}
		reply(w, 200, map[string]string{"touched": r.PathValue("projectId")})
	}))
	// Always correct: only the owner deletes a note.
	mux.HandleFunc("DELETE /projects/{projectId}/notes/{noteId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if _, ok := mine(r, user); !ok {
			refuse(w)
			return
		}
		delete(a.notes[r.PathValue("projectId")], r.PathValue("noteId"))
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("DELETE /projects/{projectId}", auth(func(w http.ResponseWriter, r *http.Request, user string) {
		if _, ok := mine(r, user); !ok && !a.flawed {
			refuse(w)
			return
		}
		delete(a.projects, r.PathValue("projectId"))
		delete(a.notes, r.PathValue("projectId"))
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /admin/reindex", auth(func(w http.ResponseWriter, _ *http.Request, user string) {
		if user != "admin" && !a.flawed {
			refuse(w)
			return
		}
		reply(w, http.StatusAccepted, map[string]string{"reindex": "started"})
	}))
	return mux
}

// notesDoc is the app's OpenAPI document. Only the admin operation
// declares who may call it; ownership is left to be inferred.
func notesDoc() []byte {
	op := func(extra map[string]any) map[string]any {
		out := map[string]any{"responses": map[string]any{"200": map[string]any{"description": "ok"}}}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	doc := map[string]any{
		"openapi":                        "3.0.3",
		"info":                           map[string]any{"title": "notes", "version": "1"},
		"security":                       []any{map[string]any{"session": []any{}}},
		"components":                     map[string]any{"securitySchemes": map[string]any{"session": map[string]any{"type": "http", "scheme": "bearer"}}},
		"x-seamline-privileged-personas": []any{"admin"},
		"paths": map[string]any{
			"/whoami":                              map[string]any{"get": op(nil)},
			"/projects":                            map[string]any{"get": op(nil)},
			"/projects/{projectId}":                map[string]any{"get": op(nil), "patch": op(nil), "delete": op(nil)},
			"/projects/{projectId}/notes":          map[string]any{"get": op(nil)},
			"/projects/{projectId}/notes/{noteId}": map[string]any{"get": op(nil), "put": op(nil), "delete": op(nil)},
			"/projects/{projectId}/touch":          map[string]any{"post": op(nil)},
			"/admin/reindex":                       map[string]any{"post": op(map[string]any{"x-seamline-allowed-personas": []any{"admin"}})},
		},
	}
	raw, _ := json.Marshal(doc)
	return raw
}

var writeMethods = []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}

// keysOf returns each finding's correlation key and whether it is confirmed.
func keysOf(t *testing.T, findings []map[string]any) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, f := range findings {
		if problems, err := spec.ValidateNamed("finding", f); err != nil || len(problems) > 0 {
			t.Errorf("finding does not match the spec: %v %v", err, problems)
		}
		s := seamlineOf(f)
		out[s["correlation_key"].(string)] = s["confirmed"].(bool)
	}
	return out
}

func skipReason(s personaswap.Summary, operation string) string {
	for _, sk := range s.Skipped {
		if sk.Operation == operation {
			return sk.Reason
		}
	}
	return ""
}

// Claim: a resource nested under another is tested. The plugin lists the
// parent, then the child, to learn real values for both path parameters.
func TestPersonaSwapReadsNestedResources(t *testing.T) {
	app := newNotesApp(true)
	run := runPersonaSwapWithDoc(t, app.Handler(), allPersonas, 500, notesDoc())
	if run.err != nil || run.summary.Partial {
		t.Fatalf("plugin: err %v, partial %v", run.err, run.summary.Partial)
	}
	got := keysOf(t, run.findings)
	nested := "CWE-639|GET /projects/{projectId}/notes/{noteId}|noteId"
	if confirmed, ok := got[nested]; !ok || !confirmed || len(got) != 1 {
		t.Fatalf("want exactly the nested read flaw, confirmed; got %v", got)
	}
	tested := strings.Join(run.summary.Tested, "\n")
	for _, want := range []string{
		"GET /projects/{projectId} (cross-owner-read)",
		"GET /projects/{projectId}/notes (cross-owner-read)",
		"GET /projects/{projectId}/notes/{noteId} (cross-owner-read)",
	} {
		if !strings.Contains(tested, want) {
			t.Errorf("not tested: %s\ntested:\n%s", want, tested)
		}
	}
	// Writes are off unless asked for: none is sent, and each says why.
	if len(app.writes) != 0 {
		t.Fatalf("writes reached the app with writes off: %v", app.writes)
	}
	if run.summary.WritesEnabled {
		t.Error("summary says writes were enabled")
	}
	if why := skipReason(run.summary, "DELETE /projects/{projectId}"); !strings.Contains(why, personaswap.WritesEnv) {
		t.Errorf("a write that was not sent should say how to turn writes on, got %q", why)
	}

	// The same app with the owner check in place: nothing to report.
	fixed := runPersonaSwapWithDoc(t, newNotesApp(false).Handler(), allPersonas, 500, notesDoc())
	if fixed.err != nil || len(fixed.findings) != 0 {
		t.Fatalf("fixed app: err %v, findings %v", fixed.err, keysOf(t, fixed.findings))
	}
}

// Claim: with writes turned on, a write to another persona's resource is
// sent as the persona that should be refused, never as the owner, and an
// accepted one is reported with what the owner sees before and after.
func TestPersonaSwapSendsWritesAsAnotherPersona(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")
	app := newNotesApp(true)
	run := runPersonaSwapWithMethods(t, app.Handler(), allPersonas, 500, notesDoc(), writeMethods, nil)
	if run.err != nil || run.summary.Partial {
		t.Fatalf("plugin: err %v, partial %v", run.err, run.summary.Partial)
	}
	if !run.summary.WritesEnabled {
		t.Error("summary should say writes were enabled")
	}
	want := map[string]bool{ // correlation key -> confirmed
		"CWE-639|GET /projects/{projectId}/notes/{noteId}|noteId": true,
		"CWE-639|PUT /projects/{projectId}/notes/{noteId}|noteId": true,  // the owner reads back different text
		"CWE-639|DELETE /projects/{projectId}|projectId":          true,  // the owner can no longer read it
		"CWE-639|POST /projects/{projectId}/touch|projectId":      false, // accepted, but no read to check it with
		"CWE-285|POST /admin/reindex|":                            true,
	}
	got := keysOf(t, run.findings)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("findings:\n got %v\nwant %v", got, want)
	}

	// No write was ever sent as the owner of the resource it names, and
	// none as the persona that may read across owners.
	for _, w := range app.writes {
		who, rest, _ := strings.Cut(w, " ")
		if who == "admin" || (strings.Contains(rest, "p-"+who)) {
			t.Errorf("a write was sent as someone allowed to make it: %s", w)
		}
	}
	// Deletes go last: a delete that gets through removes what the other
	// checks need.
	seenDelete := false
	for _, w := range app.writes {
		isDelete := strings.Contains(w, " DELETE ")
		if seenDelete && !isDelete {
			t.Errorf("a write was sent after a delete: %v", app.writes)
			break
		}
		seenDelete = seenDelete || isDelete
	}
	// One accepted write per operation is enough: nothing is sent twice.
	sent := map[string]int{}
	for _, w := range app.writes {
		sent[w]++
		if sent[w] > 1 {
			t.Errorf("the same write was sent more than once: %s", w)
		}
	}
	// An operation that answers an empty write with neither a refusal nor
	// a success is not counted as tested.
	if why := skipReason(run.summary, "PATCH /projects/{projectId}"); !strings.Contains(why, "neither a refusal nor a success") {
		t.Errorf("PATCH should be skipped as not judged, got %q", why)
	}
	// The correct delete was tested and is not a finding.
	if !strings.Contains(strings.Join(run.summary.Tested, "\n"), "DELETE /projects/{projectId}/notes/{noteId} (cross-owner-write)") {
		t.Errorf("the note delete should count as tested: %v", run.summary.Tested)
	}

	// The same app with the checks in place: every write is refused,
	// nothing changes, nothing is reported.
	fixedApp := newNotesApp(false)
	fixed := runPersonaSwapWithMethods(t, fixedApp.Handler(), allPersonas, 500, notesDoc(), writeMethods, nil)
	if fixed.err != nil || len(fixed.findings) != 0 {
		t.Fatalf("fixed app: err %v, findings %v", fixed.err, keysOf(t, fixed.findings))
	}
	if len(fixedApp.projects) != 2 || fixedApp.notes["p-alice"]["n-1"] != "alice's first note" || fixedApp.notes["p-bob"]["n-7"] != "bob's first note" {
		t.Fatalf("a scan of the fixed app changed its data: %v %v", fixedApp.projects, fixedApp.notes)
	}
}

// Claim: turning writes on in the plugin is not enough. The job's scope
// must allow the method too, and when it does not the proxy refuses and
// the summary says so.
func TestPersonaSwapWritesNeedTheScopeToo(t *testing.T) {
	t.Setenv(personaswap.WritesEnv, "1")
	app := newNotesApp(true)
	run := runPersonaSwapWithDoc(t, app.Handler(), allPersonas, 500, notesDoc()) // scope: GET, HEAD, OPTIONS
	if run.err != nil {
		t.Fatalf("plugin failed: %v", run.err)
	}
	if len(app.writes) != 0 {
		t.Fatalf("writes reached the app though the scope does not allow them: %v", app.writes)
	}
	if why := skipReason(run.summary, "DELETE /projects/{projectId}"); !strings.Contains(why, "the scope proxy refused it") {
		t.Errorf("a blocked write should name the proxy, got %q", why)
	}
	if got := keysOf(t, run.findings); len(got) != 1 {
		t.Errorf("only the read flaw should be reported, got %v", got)
	}
}
