package pluginkit

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// Claim: a request goes to the job's base URL through the scope proxy and
// names its persona; a request with no persona names none.
func TestARequestGoesThroughTheProxyAsItsPersona(t *testing.T) {
	p := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Order", "42")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("hello"))
	}, nil)
	k := newKit(t, p.URL(), 10)

	resp, err := k.Get(shortCtx(t), "buyer", "/orders/1")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusAccepted || string(resp.Body) != "hello" || resp.Header.Get("X-Order") != "42" || resp.BlockReason != "" {
		t.Errorf("response = %d %q %v, block reason %q", resp.Status, resp.Body, resp.Header, resp.BlockReason)
	}
	if _, err := k.Get(shortCtx(t), "", "/public"); err != nil {
		t.Fatal(err)
	}

	got := p.proxied()
	if len(got) != 2 {
		t.Fatalf("the proxy saw %d requests, want 2", len(got))
	}
	// The base URL ends in a slash and the path starts with one: one slash.
	if got[0].Method != http.MethodGet || got[0].URL != "http://app.example.test/orders/1" {
		t.Errorf("first request = %s %s", got[0].Method, got[0].URL)
	}
	if got[0].Header.Get(PersonaHeader) != "buyer" {
		t.Errorf("persona header = %q, want buyer", got[0].Header.Get(PersonaHeader))
	}
	if got[0].Body != "" || got[0].Header.Get("Content-Type") != "" {
		t.Errorf("a GET carried a body %q or content type %q", got[0].Body, got[0].Header.Get("Content-Type"))
	}
	if _, has := got[1].Header[PersonaHeader]; has {
		t.Errorf("a request with no persona carried the persona header: %v", got[1].Header[PersonaHeader])
	}
	if k.Requests() != 2 {
		t.Errorf("Requests() = %d after two requests", k.Requests())
	}
}

// Claim: Send carries the method, body and content type it was given, and
// leaves the content type off when given none.
func TestSendCarriesItsMethodBodyAndContentType(t *testing.T) {
	p := startProxy(t, func(http.ResponseWriter, *http.Request) {}, nil)
	k := newKit(t, p.URL(), 10)
	if _, err := k.Send(shortCtx(t), http.MethodPut, "/orders/1", "buyer", "application/json", []byte(`{"qty":2}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Send(shortCtx(t), http.MethodDelete, "/orders/1", "buyer", "", nil); err != nil {
		t.Fatal(err)
	}
	got := p.proxied()
	if len(got) != 2 {
		t.Fatalf("the proxy saw %d requests, want 2", len(got))
	}
	if got[0].Method != http.MethodPut || got[0].URL != "http://app.example.test/orders/1" || got[0].Body != `{"qty":2}` ||
		got[0].Header.Get("Content-Type") != "application/json" || got[0].Header.Get(PersonaHeader) != "buyer" {
		t.Errorf("first request = %+v", got[0])
	}
	if got[1].Method != http.MethodDelete || got[1].Body != "" {
		t.Errorf("second request = %+v", got[1])
	}
	if _, has := got[1].Header["Content-Type"]; has {
		t.Errorf("a request with no content type carried one: %v", got[1].Header["Content-Type"])
	}
}

// Claim: the job's request budget is a hard limit. The last request inside
// it is sent, the next is refused before it leaves, and a refusal does not
// count as a request.
func TestTheRequestBudgetIsEnforced(t *testing.T) {
	p := startProxy(t, func(http.ResponseWriter, *http.Request) {}, nil)
	k := newKit(t, p.URL(), 2)
	for i := 1; i <= 2; i++ {
		if _, err := k.Get(shortCtx(t), "buyer", "/orders"); err != nil {
			t.Fatalf("request %d of a budget of 2 was refused: %v", i, err)
		}
	}
	for i := 0; i < 3; i++ {
		resp, err := k.Get(shortCtx(t), "buyer", "/orders")
		if !errors.Is(err, ErrBudget) || resp != nil {
			t.Fatalf("a request past the budget returned %v, %v; want ErrBudget", resp, err)
		}
		if _, err := k.Send(shortCtx(t), http.MethodPost, "/orders", "buyer", "text/plain", []byte("x")); !errors.Is(err, ErrBudget) {
			t.Fatalf("a Send past the budget returned %v; want ErrBudget", err)
		}
	}
	if n := len(p.proxied()); n != 2 {
		t.Errorf("the proxy saw %d requests with a budget of 2", n)
	}
	if k.Requests() != 2 {
		t.Errorf("Requests() = %d after the budget of 2 was spent and more were refused", k.Requests())
	}
}

// Claim: a budget of zero means no limit set by the job.
func TestABudgetOfZeroIsNoLimit(t *testing.T) {
	p := startProxy(t, func(http.ResponseWriter, *http.Request) {}, nil)
	k := newKit(t, p.URL(), 1)
	k.Job.Budget.MaxRequests = 0
	for i := 1; i <= 3; i++ {
		if _, err := k.Get(shortCtx(t), "", "/orders"); err != nil {
			t.Fatalf("request %d with no budget set was refused: %v", i, err)
		}
	}
	if k.Requests() != 3 {
		t.Errorf("Requests() = %d after three requests", k.Requests())
	}
}

// Claim: when the proxy says the budget is spent, the plugin gets ErrBudget;
// any other refusal by the proxy comes back as a response that says why and
// is not OK.
func TestAProxyRefusalIsToldApartFromATargetAnswer(t *testing.T) {
	reason := "budget_exhausted"
	p := startProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seamline-Block-Reason", r.Header.Get("X-Test-Reason"))
		_, _ = w.Write([]byte("refused"))
	}, nil)
	k := newKit(t, p.URL(), 10)
	// The stand-in proxy echoes the reason the test asks for.
	k.client.Transport = addHeader{k.client.Transport, "X-Test-Reason", &reason}

	resp, err := k.Get(shortCtx(t), "buyer", "/orders")
	if !errors.Is(err, ErrBudget) || resp != nil {
		t.Errorf("the proxy's budget refusal returned %v, %v; want ErrBudget", resp, err)
	}

	reason = "out_of_scope"
	resp, err = k.Get(shortCtx(t), "buyer", "/orders")
	if err != nil {
		t.Fatalf("a scope refusal should be a response, got error %v", err)
	}
	if resp.BlockReason != "out_of_scope" || resp.OK() {
		t.Errorf("scope refusal: status %d, block reason %q, OK() = %v", resp.Status, resp.BlockReason, resp.OK())
	}
}

// addHeader sets one header on every request before passing it on.
type addHeader struct {
	next  http.RoundTripper
	name  string
	value *string
}

func (a addHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(a.name, *a.value)
	return a.next.RoundTrip(r)
}

// Claim: only a 2xx answer that the proxy did not block is OK.
func TestOnlyAnUnblocked2xxIsOK(t *testing.T) {
	for _, c := range []struct {
		status int
		reason string
		want   bool
	}{
		{199, "", false}, {200, "", true}, {204, "", true}, {299, "", true}, {300, "", false},
		{404, "", false}, {500, "", false}, {200, "out_of_scope", false},
	} {
		r := &Response{Status: c.status, BlockReason: c.reason}
		if r.OK() != c.want {
			t.Errorf("status %d, block reason %q: OK() = %v, want %v", c.status, c.reason, r.OK(), c.want)
		}
	}
}

// Claim: a redirect is reported to the plugin, not followed.
func TestARedirectIsReportedNotFollowed(t *testing.T) {
	p := startProxy(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example.test/next", http.StatusFound)
	}, nil)
	k := newKit(t, p.URL(), 10)
	resp, err := k.Get(shortCtx(t), "buyer", "/orders")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusFound || resp.Header.Get("Location") != "http://elsewhere.example.test/next" {
		t.Errorf("response = %d, Location %q; want the 302 itself", resp.Status, resp.Header.Get("Location"))
	}
	if n := len(p.proxied()); n != 1 || k.Requests() != 1 {
		t.Errorf("the proxy saw %d requests and Requests() = %d; the redirect was followed", n, k.Requests())
	}
}

// Claim: a plugin keeps at most the size limit of a response body, from a
// target or from a service.
func TestAResponseBodyIsCutAtItsSizeLimit(t *testing.T) {
	big := append(bytes.Repeat([]byte("a"), maxBody), []byte("past-the-limit")...)
	p := startProxy(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(big) }, nil)
	k := newKit(t, p.URL(), 10)

	resp, err := k.Get(shortCtx(t), "buyer", "/export")
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != maxBody || bytes.Contains(resp.Body, []byte("past")) {
		t.Errorf("a target's body was kept to %d bytes, want %d", len(resp.Body), maxBody)
	}
	resp, err = k.Service(shortCtx(t), http.MethodGet, "http://model.example.test/v1/export", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != maxBody || bytes.Contains(resp.Body, []byte("past")) {
		t.Errorf("a service's body was kept to %d bytes, want %d", len(resp.Body), maxBody)
	}
}

// Claim: a service call goes through the scope proxy with the headers and
// body it was given, carries no credential of the plugin's, and does not
// spend the job's request budget.
func TestAServiceCallGoesThroughTheProxyOutsideTheRequestBudget(t *testing.T) {
	p := startProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Host, "model.") {
			w.Header().Set("X-Seamline-Block-Reason", "service_path")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("answer"))
		}
	}, nil)
	k := newKit(t, p.URL(), 1)
	if _, err := k.Get(shortCtx(t), "buyer", "/orders"); err != nil {
		t.Fatal(err)
	}

	// The request budget is now spent; the service has its own.
	resp, err := k.Service(shortCtx(t), http.MethodPost, "http://model.example.test/v1/messages",
		map[string]string{"Content-Type": "application/json", "X-Model": "small"}, []byte(`{"prompt":"hi"}`))
	if err != nil {
		t.Fatalf("a service call was refused once the request budget was spent: %v", err)
	}
	if resp.Status != http.StatusForbidden || string(resp.Body) != "answer" || resp.BlockReason != "service_path" || resp.Header.Get("X-Seamline-Block-Reason") != "service_path" {
		t.Errorf("service response = %d %q, block reason %q", resp.Status, resp.Body, resp.BlockReason)
	}
	if k.Requests() != 1 {
		t.Errorf("Requests() = %d: a service call was counted against the request budget", k.Requests())
	}
	got := p.proxied()
	if len(got) != 2 {
		t.Fatalf("the proxy saw %d requests, want 2", len(got))
	}
	call := got[1]
	if call.Method != http.MethodPost || call.URL != "http://model.example.test/v1/messages" || call.Body != `{"prompt":"hi"}` ||
		call.Header.Get("Content-Type") != "application/json" || call.Header.Get("X-Model") != "small" {
		t.Errorf("service call as the proxy saw it = %+v", call)
	}
	if call.Header.Get("Authorization") != "" || call.Header.Get(PersonaHeader) != "" {
		t.Errorf("a service call carried a credential or persona of the plugin's: %v", call.Header)
	}
}

// Claim: a request that cannot be made or answered is an error, never an
// empty response.
func TestARequestThatFailsIsAnError(t *testing.T) {
	p := startProxy(t, func(http.ResponseWriter, *http.Request) {}, nil)
	k := newKit(t, p.URL(), 10)

	if resp, err := k.Send(shortCtx(t), "NOT A METHOD", "/orders", "buyer", "", nil); err == nil || resp != nil {
		t.Errorf("a request with an invalid method returned %v, %v", resp, err)
	}
	if resp, err := k.Service(shortCtx(t), "NOT A METHOD", "http://model.example.test/", nil, nil); err == nil || resp != nil {
		t.Errorf("a service call with an invalid method returned %v, %v", resp, err)
	}
	if n := len(p.proxied()); n != 0 {
		t.Errorf("the proxy saw %d requests with invalid methods", n)
	}

	p.srv.Close()
	if resp, err := k.Get(shortCtx(t), "buyer", "/orders"); err == nil || resp != nil {
		t.Errorf("a request to a proxy that is gone returned %v, %v", resp, err)
	}
	if resp, err := k.Service(shortCtx(t), http.MethodGet, "http://model.example.test/", nil, nil); err == nil || resp != nil {
		t.Errorf("a service call to a proxy that is gone returned %v, %v", resp, err)
	}
	if _, err := k.ProxyStats(shortCtx(t)); err == nil {
		t.Error("ProxyStats succeeded against a proxy that is gone")
	}
}

// Claim: a response whose body breaks off part-way is an error, not a short
// body passed off as the whole answer.
func TestABodyThatBreaksOffIsAnError(t *testing.T) {
	p := startProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
		// Returning with fewer bytes than promised makes the server drop
		// the connection.
	}, nil)
	k := newKit(t, p.URL(), 10)
	if resp, err := k.Get(shortCtx(t), "buyer", "/orders"); err == nil {
		t.Errorf("a broken-off body returned %q with no error", resp.Body)
	}
	if resp, err := k.Service(shortCtx(t), http.MethodGet, "http://model.example.test/", nil, nil); err == nil {
		t.Errorf("a broken-off service body returned %q with no error", resp.Body)
	}
}

// Claim: the plugin asks the proxy itself for the job's counts, directly and
// with the job's credentials, and reports an answer that is not 200 as an
// error.
func TestProxyStatsAreAskedOfTheProxyWithTheJobsCredentials(t *testing.T) {
	var status atomic.Int64
	status.Store(http.StatusOK)
	p := startProxy(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.seamline/stats" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(`{"requests":7,"personas":{"buyer":{"authenticated":5,"rejected":1,"other":1}},"service_requests":2,"service_redactions":3}`))
	})
	k := newKit(t, p.URL(), 10)

	st, err := k.ProxyStats(shortCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	buyer := st.Personas["buyer"]
	if st.Requests != 7 || st.ServiceRequests != 2 || st.ServiceRedactions != 3 || buyer.Authenticated != 5 || buyer.Rejected != 1 || buyer.Other != 1 {
		t.Errorf("stats = %+v", st)
	}
	asked := p.directTo("/.seamline/stats")
	if len(asked) != 1 {
		t.Fatalf("the proxy was asked for stats %d times directly, want 1", len(asked))
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("job-1:token"))
	if got := asked[0].Header.Get("Proxy-Authorization"); got != want {
		t.Errorf("Proxy-Authorization = %q, want %q", got, want)
	}
	if k.Requests() != 0 {
		t.Errorf("Requests() = %d: asking for stats was counted as a request to the target", k.Requests())
	}

	status.Store(http.StatusServiceUnavailable)
	if _, err := k.ProxyStats(shortCtx(t)); err == nil || !strings.Contains(err.Error(), "status 503") {
		t.Errorf("a 503 from the proxy's stats should be an error naming the status, got %v", err)
	}
}
