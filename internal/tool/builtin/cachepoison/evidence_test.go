package cachepoison

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// EVERY FINDING HERE CLAIMS Validated=true, AND internal/state's proof contract
// downgrades that to advisory unless evidence.HasProof(store, finding.ID) is
// true. Binding is not something the adapter does; it happens because the
// adapter's client has a nil Transport (so the installed recorder sees it) and
// because Execute's own ctx is propagated into every request (so the recorder
// knows which action the exchange belongs to). Both are easy to break by
// accident — a local &http.Transport{}, a context.Background() in one helper —
// and neither shows up in any other test.
//
// The audit could not check this end to end, because the tool is not registered
// and so cannot be driven through the engine. This test does what the engine
// does, in the three lines that matter (engine.go: TagContext around Execute,
// then Associate the captured ids with each finding), and then asks the
// contract's own oracle.
func TestFindingsBindToArchivedExchanges(t *testing.T) {
	store := evidence.NewMemStore()
	restore, already := evidence.Install(store)
	if already {
		t.Skip("another recorder is installed in this process")
	}
	t.Cleanup(restore)

	srv := httptest.NewServer(&front{app: portal, keyQuery: true, storeByPath: extRule})
	t.Cleanup(srv.Close)

	// Exactly what internal/engine does for an admitted action.
	ctx, capt := evidence.TagContext(context.Background(), "cachepoison", "a1")
	res, err := New().Execute(ctx, action.Action{ID: "a1", Target: srv.URL, Params: operatorSession()})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("no finding, so there is nothing to bind and this test proves nothing")
	}
	ids := capt.IDs()
	if len(ids) == 0 {
		t.Fatal("the recorder captured NO exchange for this action. The adapter's client must " +
			"keep a nil Transport and must pass Execute's ctx into every request, or every " +
			"finding it mints lands advisory")
	}
	for _, f := range res.Findings {
		store.Associate(f.ID, ids...)
		if !evidence.HasProof(store, f.ID) {
			t.Errorf("finding %s (%q) has no bound evidence, so the proof contract will strip its "+
				"Validated flag", f.ID, f.Title)
		}
		if f.ID == "" || f.Tool != "cachepoison" {
			t.Errorf("a finding must carry the id and tool the engine binds on: %+v", f.ID)
		}
		if f.Severity != state.SeverityHigh && f.Severity != state.SeverityMedium {
			t.Errorf("unexpected severity on %s: %v", f.ID, f.Severity)
		}
	}
}
