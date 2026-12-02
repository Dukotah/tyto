package engine

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
	"github.com/dukotah/tyto/internal/tool/builtin/cloudconf"
	"github.com/dukotah/tyto/internal/tool/builtin/cloudmeta"
)

// An adapter that is never dispatched scores zero. The cloud tier is only
// reachable deterministically through these two lists — cloudmeta at every
// DISCOVERED parameterized endpoint (the server-side-fetch parameter does not
// exist before recon), cloudconf at every web service — so this asserts the
// wiring, not the adapters. The tool names are read from the registry, so a
// rename breaks here instead of silently un-arming the class.
func TestCloudAdaptersAreDeterministicallyDispatched(t *testing.T) {
	reg := tool.NewRegistry()
	reg.MustRegister(cloudmeta.New())
	reg.MustRegister(cloudconf.New())

	st := state.New()
	st.AddAsset(&state.Asset{ID: "svc", Type: "service", Value: "http://127.0.0.1:8084"})
	st.AddAsset(&state.Asset{ID: "ep", Type: "endpoint", Value: "http://127.0.0.1:8084/fetch?url=http://example.test/healthz"})

	e := &Engine{tools: reg, state: st, seen: map[string]bool{}}

	want := map[string]string{
		cloudconf.New().Name(): "http://127.0.0.1:8084",
		cloudmeta.New().Name(): "http://127.0.0.1:8084/fetch?url=http://example.test/healthz",
	}
	got := map[string]string{}
	for _, a := range append(e.serviceBatteryActions(), e.endpointInjectionActions()...) {
		if _, ok := want[a.Tool]; ok {
			got[a.Tool] = a.Target
		}
	}
	for name, target := range want {
		if got[name] != target {
			t.Errorf("%s was dispatched at %q, want %q (it is not in the deterministic sweep)", name, got[name], target)
		}
	}
	// Both actions must carry the adapter's own authoritative risk/category, not
	// an invented one: the guard reads the registry, and a mismatch here would
	// mean the engine proposing something the snapshot never authorized.
	for _, a := range append(e.serviceBatteryActions(), e.endpointInjectionActions()...) {
		tl, ok := reg.Get(a.Tool)
		if !ok {
			continue
		}
		if a.Risk != tl.MaxRisk() || a.Category != tl.Category().String() {
			t.Errorf("%s dispatched as %s/%v, the adapter declares %s/%v",
				a.Tool, a.Category, a.Risk, tl.Category(), tl.MaxRisk())
		}
		if !strings.Contains(a.Rationale, "methodology") {
			t.Errorf("%s dispatched with no methodology rationale: %q", a.Tool, a.Rationale)
		}
	}
}
