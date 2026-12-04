package server_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/juliedavila/seamline/internal/orchestrator"
	"github.com/juliedavila/seamline/internal/server"
)

// changed copies the rig's registry with one app's binding rewritten, as an
// edited registry file would be after a reload.
func (r *rig) changed(app string, edit func(*orchestrator.App)) orchestrator.Registry {
	reg := r.svc.Orch.Registry
	apps := map[string]orchestrator.App{}
	for name, a := range reg.Apps {
		if name == app {
			if a.Pipeline != nil {
				p := *a.Pipeline
				a.Pipeline = &p
			}
			edit(&a)
		}
		apps[name] = a
	}
	reg.Apps = apps
	if err := reg.Validate(); err != nil {
		r.t.Fatal(err)
	}
	return reg
}

// A reloaded registry decides every request from then on, and a scan
// already in flight finishes under the registry it started with.
func TestAReloadAppliesToNewRequestsAndSparesTheRunInFlight(t *testing.T) {
	r := newRig(t, true)
	status, out := r.submit(r.token(nil), good)
	if status != http.StatusAccepted {
		t.Fatalf("submit: %d %v", status, out)
	}
	inFlight := out["run_id"].(string)

	other := server.Request{App: "payments-api", Version: "1", Commit: sha, Env: "staging"}
	if status, _ := r.do(http.MethodPost, "/v1/runs", r.token(nil), mustJSON(t, other)); status != http.StatusForbidden {
		t.Fatalf("before the reload this pipeline could request payments-api: %d", status)
	}
	r.svc.Reload(r.changed("payments-api", func(a *orchestrator.App) {
		a.Pipeline.Match = map[string][]string{"repository_id": {"4242"}, "ref": {"refs/heads/main"}}
	}), r.svc.Orch.Runner)
	if status, out := r.submit(r.token(nil), other); status != http.StatusAccepted {
		t.Fatalf("after the reload the new binding was not used: %d %v", status, out)
	}

	close(r.hold)
	if rec := r.wait(inFlight); rec["status"] != orchestrator.StatusComplete {
		t.Fatalf("the run in flight did not finish as it would have: %v", rec["status"])
	}
}

// A reload that drops an app answers for its runs as for an app the caller
// may not see. It does not fall over on the binding that is gone.
func TestAReloadThatDropsAnAppRefusesItsRuns(t *testing.T) {
	r := newRig(t, false)
	status, out := r.do(http.MethodPost, "/v1/runs", r.token(nil), mustJSON(t, good))
	if status != http.StatusAccepted {
		t.Fatalf("submit: %d %v", status, out)
	}
	id := out["run_id"].(string)
	r.wait(id)
	r.svc.Reload(r.changed("orders-api", func(a *orchestrator.App) { a.Pipeline = nil }), r.svc.Orch.Runner)
	if status, _ := r.do(http.MethodGet, "/v1/runs/"+id, r.token(nil), nil); status != http.StatusForbidden {
		t.Fatalf("a run of an app no longer bound answered %d", status)
	}
	if status, _ := r.do(http.MethodPost, "/v1/runs", r.token(nil), mustJSON(t, good)); status != http.StatusForbidden {
		t.Fatalf("an app no longer bound still took a request: %d", status)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
