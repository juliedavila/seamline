package agent_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/juliedavila/seamline/internal/modeltest"
	"github.com/juliedavila/seamline/internal/plugins/agent"
)

// What a reported finding has to show before it is recorded, and what is
// kept as evidence of it.

// Bearer values the rig's proxy attaches for each persona.
const (
	asBasic = "Bearer demo-alice" // customer_basic
	asOther = "Bearer demo-bob"   // customer_other
	asAdmin = "Bearer demo-admin" // admin, privileged in the demo document
)

// orders is an app with one collection and one object, each answered per
// caller: listing and object map the caller's credential to the body it
// gets. A caller with no listing gets 401; with no object, 404.
func orders(listing, object map[string]string) http.Handler {
	mux := http.NewServeMux()
	serve := func(bodies map[string]string, missing int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			body, ok := bodies[r.Header.Get("Authorization")]
			if !ok {
				w.WriteHeader(missing)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}
	}
	mux.HandleFunc("GET /orders", serve(listing, http.StatusUnauthorized))
	mux.HandleFunc("GET /orders/1", serve(object, http.StatusNotFound))
	return mux
}

var ownListings = map[string]string{asBasic: `[{"id":1,"owner":"basic"}]`, asOther: `[{"id":2,"owner":"other"}]`}

func other(path string, more map[string]any) modeltest.Step {
	in := map[string]any{"claim": "other", "title": "Something looks wrong at " + path, "method": "GET", "path": path}
	for k, v := range more {
		in[k] = v
	}
	return call("report_finding", in)
}

// byPath finds the recorded finding for a path.
func (r *rig) byPath(path string) map[string]any {
	r.t.Helper()
	for _, f := range r.findings() {
		if seam(f)["endpoint"].(map[string]any)["path"] == path {
			return f
		}
	}
	r.t.Fatalf("no finding recorded for %s", path)
	return nil
}

// Claim: a privileged persona that lists everyone's objects does not make an object shared; the cross-user read is still confirmed.
func TestAPrivilegedPersonaListingEverythingDoesNotHideACrossUserRead(t *testing.T) {
	listing := map[string]string{asBasic: ownListings[asBasic], asOther: ownListings[asOther],
		asAdmin: `[{"id":1,"owner":"basic"},{"id":2,"owner":"other"}]`}
	const object = `{"id":1,"owner":"basic"}`
	app := orders(listing, map[string]string{asBasic: object, asOther: object, asAdmin: object})
	r := newRigFor(t, app, nil, readOnly, 50)
	sum, err := r.runPlayed(plays(crossUser("customer_other", "customer_basic", "/orders/1"), done), agent.Limits{})
	if err != nil || sum.Findings != 1 || sum.Unconfirmed != 0 || sum.Rejected != 0 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if f := seam(r.findings()[0]); f["confirmed"] != true || f["correlation_key"] != "CWE-639|GET /orders/{id}|id" {
		t.Fatalf("finding %v", f)
	}
}

// Claim: a cross-user read is refused when the reader is answered but does not get the owner's object, or the owner cannot read it.
func TestCrossUserReadNeedsTheOwnersExactObject(t *testing.T) {
	cases := map[string]struct {
		object map[string]string
		want   string
	}{
		"reader gets a different answer": {map[string]string{asBasic: `{"id":1,"owner":"basic","note":"private"}`, asOther: `{"id":1,"hidden":true}`},
			"the reading persona did not get the owner's object back"},
		"owner cannot read the object": {map[string]string{asOther: `{"id":1,"owner":"basic"}`},
			"the owner persona cannot read the object itself"},
	}
	for name, c := range cases {
		p := plays(crossUser("customer_other", "customer_basic", "/orders/1"), done)
		r := newRigFor(t, orders(ownListings, c.object), nil, readOnly, 50)
		sum, err := r.runPlayed(p, agent.Limits{})
		if err != nil || sum.Findings != 0 || sum.Rejected != 1 || len(r.findings()) != 0 {
			t.Errorf("%s: summary %+v err %v findings %v", name, sum, err, r.findings())
			continue
		}
		if !strings.Contains(p.told(), c.want) {
			t.Errorf("%s: the model was not told %q", name, c.want)
		}
	}
}

// statuses answers each path with the status in its name: /status/599.
func statuses() http.Handler {
	mux := http.NewServeMux()
	for path, code := range map[string]int{"/status/599": 599, "/status/600": 600} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
	}
	return mux
}

// Claim: status 599 is a server error and is confirmed; status 600 is not.
func TestServerErrorCoversTheWholeFiveHundredRange(t *testing.T) {
	claim := func(path string) modeltest.Step {
		return call("report_finding", map[string]any{"claim": "server_error", "title": "The server fails at " + path, "method": "GET", "path": path})
	}
	r := newRigFor(t, statuses(), nil, readOnly, 50)
	sum, err := r.runPlayed(plays(claim("/status/599"), claim("/status/600"), done), agent.Limits{})
	if err != nil || sum.Findings != 1 || sum.Unconfirmed != 0 || sum.Rejected != 1 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if f := seam(r.byPath("/status/599")); f["confirmed"] != true || f["correlation_key"] != "CWE-755|GET /status/599|" {
		t.Fatalf("finding %v", f)
	}
}

// Claim: an unchecked finding keeps the severity the model gave from 1 to 5, and gets 3 for anything else.
func TestAnOpinionKeepsAValidSeverityAndDefaultsAnInvalidOne(t *testing.T) {
	cases := []struct {
		path string
		more map[string]any
		want float64
	}{
		{"/probe/one", map[string]any{"severity": 1}, 1},
		{"/probe/four", map[string]any{"severity": 4}, 4},
		{"/probe/five", map[string]any{"severity": 5}, 5},
		{"/probe/six", map[string]any{"severity": 6}, 3},
		{"/probe/zero", map[string]any{"severity": 0}, 3},
		{"/probe/none", nil, 3},
	}
	var steps []modeltest.Step
	for _, c := range cases {
		steps = append(steps, other(c.path, c.more))
	}
	r := newRig(t, nil, readOnly, 50)
	sum, err := r.runPlayed(plays(steps...), agent.Limits{})
	if err != nil || sum.Findings != len(cases) || sum.Unconfirmed != len(cases) {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	for _, c := range cases {
		if got := r.byPath(c.path)["severity_id"]; got != c.want {
			t.Errorf("%s: severity %v, want %v", c.path, got, c.want)
		}
	}
}

// Claim: a finding says it was reached with a session only when a persona was used.
func TestAFindingSaysWhetherASessionWasUsed(t *testing.T) {
	p := plays(other("/probe/signed-in", map[string]any{"persona": "customer_basic"}), other("/probe/anonymous", nil), done)
	r := newRig(t, nil, readOnly, 50)
	if sum, err := r.runPlayed(p, agent.Limits{}); err != nil || sum.Findings != 2 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	proof := func(path string) map[string]any { return seam(r.byPath(path))["auth_proof"].(map[string]any) }
	if p := proof("/probe/signed-in"); p["authenticated"] != true || p["persona"] != "customer_basic" {
		t.Errorf("signed-in finding: %v", p)
	}
	if p := proof("/probe/anonymous"); p["authenticated"] != false || p["persona"] != "" {
		t.Errorf("anonymous finding: %v", p)
	}
}

// Claim: the evidence kept for a finding shows the request as it was sent, with its query string when it had one and without a stray "?" when it had none.
func TestEvidenceShowsTheRequestThatWasSent(t *testing.T) {
	p := plays(other("/probe/with-query", map[string]any{"query": "verbose=1&page=2"}), other("/probe/plain", nil), done)
	r := newRig(t, nil, readOnly, 50)
	if sum, err := r.runPlayed(p, agent.Limits{}); err != nil || sum.Findings != 2 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	files, err := filepath.Glob(filepath.Join(r.work, "out", "evidence", "*", "request.txt"))
	if err != nil || len(files) != 2 {
		t.Fatalf("evidence files %v err %v", files, err)
	}
	kept := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		first, _, _ := strings.Cut(string(raw), "\n")
		kept[first] = true
	}
	for _, want := range []string{"GET /probe/with-query?verbose=1&page=2", "GET /probe/plain"} {
		if !kept[want] {
			t.Errorf("no evidence opens with %q; got %v", want, kept)
		}
	}
}

// Claim: the model is shown at most the body cap of a response, the default cap when none is set, and is told how much was left out.
func TestTheModelSeesNoMoreOfAResponseThanTheBodyCap(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("word ", 2000))) // 10000 bytes
	})
	cases := map[string]struct {
		limits agent.Limits
		want   string
	}{
		"no cap set": {agent.Limits{}, "[truncated 6000 bytes]"},
		"cap of 100": {agent.Limits{BodyCap: 100}, "[truncated 9900 bytes]"},
	}
	for name, c := range cases {
		p := plays(call("http_request", map[string]any{"method": "GET", "path": "/long"}), done, done)
		r := newRigFor(t, app, nil, readOnly, 50)
		if sum, err := r.runPlayed(p, c.limits); err != nil || sum.Steps != 1 {
			t.Fatalf("%s: summary %+v err %v", name, sum, err)
		}
		told := p.told()
		if !strings.Contains(told, c.want) {
			t.Errorf("%s: the model was not told %q", name, c.want)
		}
		shown := strings.Count(told, "word ")
		if limit := (10000 - len(c.want)) / 5; shown == 0 || shown > limit {
			t.Errorf("%s: the model was shown %d words of the response", name, shown)
		}
	}
}

// Claim: the application's content type is redacted and capped like its body before the model sees it.
func TestTheModelSeesTheContentTypeRedactedAndCapped(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; owner=jane.roe@example.test; "+strings.Repeat("pad ", 2000))
		_, _ = w.Write([]byte("ok"))
	})
	p := plays(call("http_request", map[string]any{"method": "GET", "path": "/echo"}), done, done)
	r := newRigFor(t, app, nil, readOnly, 50)
	if sum, err := r.runPlayed(p, agent.Limits{}); err != nil || sum.Steps != 1 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	told := p.told()
	if strings.Contains(told, "jane.roe@example.test") {
		t.Error("the model was shown an address from the content type")
	}
	if n := strings.Count(told, "pad "); n == 0 || n > 50 {
		t.Errorf("the model was shown %d words of the content type", n)
	}
}

// Claim: a finding whose replay the harness itself blocked is not recorded, and the model is told why.
func TestAFindingWhoseReplayIsBlockedIsNotRecorded(t *testing.T) {
	p := plays(call("report_finding", map[string]any{"claim": "server_error", "title": "Deleting an order fails",
		"persona": "admin", "method": "DELETE", "path": "/orders/1"}), done, done)
	r := newRig(t, nil, readOnly, 50)
	sum, err := r.runPlayed(p, agent.Limits{})
	if err != nil || sum.Findings != 0 || sum.Rejected != 1 || len(r.findings()) != 0 {
		t.Fatalf("summary %+v err %v findings %v", sum, err, r.findings())
	}
	if !strings.Contains(p.told(), "the harness blocked the replay: method_not_allowed") {
		t.Fatalf("the model was not told why:\n%s", p.told())
	}
}

// arrival is what the application saw of one request.
type arrival struct{ method, query, contentType, body string }

// Claim: a request reaches the application with the model's query string and content type, JSON is assumed only for a body sent without a type, and every request sent is counted.
func TestRequestsReachTheApplicationAsAskedAndAreCounted(t *testing.T) {
	var mu sync.Mutex
	var got []arrival
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		mu.Lock()
		got = append(got, arrival{r.Method, r.URL.RawQuery, r.Header.Get("Content-Type"), string(body)})
		mu.Unlock()
	})
	send := func(in map[string]any) modeltest.Step {
		in["path"] = "/echo"
		return call("http_request", in)
	}
	steps := []modeltest.Step{
		send(map[string]any{"method": "post", "body": `{"item":"x"}`}),
		send(map[string]any{"method": "POST", "body": "item=x", "content_type": "application/x-www-form-urlencoded"}),
		send(map[string]any{"method": "GET", "query": "?page=2&size=5"}),
		send(map[string]any{"method": "GET"}),
		done, done,
	}
	r := newRigFor(t, app, nil, []string{"GET", "POST"}, 50)
	sum, err := r.runPlayed(plays(steps...), agent.Limits{})
	if err != nil || sum.Stopped != agent.StopDone || sum.Steps != 4 {
		t.Fatalf("summary %+v err %v", sum, err)
	}
	if sum.Requests != 4 {
		t.Errorf("summary counts %d requests, 4 were sent", sum.Requests)
	}
	want := []arrival{
		{"POST", "", "application/json", `{"item":"x"}`},
		{"POST", "", "application/x-www-form-urlencoded", "item=x"},
		{"GET", "page=2&size=5", "", ""},
		{"GET", "", "", ""},
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("the application saw %d requests: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d arrived as %+v, want %+v", i+1, got[i], want[i])
		}
	}
}
