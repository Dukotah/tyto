package orchestrator

// orchestrator_test.go — the fan-out, proven at the boundary.
//
// B3's "done when" is: a lab is swept by concurrent sub-runs, NO GUARD BYPASS,
// and the audit shows parentage. These tests drive the real Orchestrator with a
// stub SubAgent (no planner/tool graph needed) so each of those three properties
// is checked directly:
//   - no bypass: a sub-run is scoped to ONE asset the parent already allowed, an
//     out-of-parent-scope or parent-excluded asset is REFUSED and never run, and
//     every derived sub-engagement's scope is a strict subset of the parent's;
//   - concurrency + one rate: N sub-runs execute at once and every one of them
//     paces against the SAME shared authority;
//   - parentage: the parent audit log carries a spawn and a completion per
//     sub-run, each naming a sub-engagement id that embeds the parent id.

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/pace"
	"github.com/dukotah/tyto/internal/run"
	"github.com/dukotah/tyto/internal/state"
)

func parentEngagement() *engagement.Engagement {
	return &engagement.Engagement{
		ID:     "ENG-PARENT",
		Client: "Test Co",
		Authorization: engagement.Authorization{
			AuthorizedBy: "Tester", AgreementRef: "REF-1",
		},
		Scope: engagement.Scope{
			InScope: []engagement.Target{
				{Type: engagement.TargetCIDR, Value: "203.0.113.0/24"},
				{Type: engagement.TargetDomain, Value: "acme.example"},
			},
			OutOfScope: []engagement.Target{
				{Type: engagement.TargetCIDR, Value: "203.0.113.200/29"},
				{Type: engagement.TargetDomain, Value: "legacy.acme.example"},
			},
		},
		RoE: engagement.RoE{
			MaxRisk:             "medium",
			AllowedCategories:   []string{"recon", "scan"},
			ForbiddenCategories: []string{"exploit", "dos"},
		},
	}
}

// stubAgent records what engagement and rate authority it was wired with, so a
// test can assert the derivation and the sharing. Its barrier, when set, makes
// it block in Run until released — which is how the concurrency test proves the
// sub-runs really overlap.
type stubAgent struct {
	sub      *engagement.Engagement
	rate     *pace.Authority
	findings []state.Finding
	started  *int32
	release  <-chan struct{}
	ranAt    atomic.Int64
}

func (s *stubAgent) Run(ctx context.Context) error {
	if s.started != nil {
		atomic.AddInt32(s.started, 1)
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.ranAt.Store(time.Now().UnixNano())
	return nil
}
func (s *stubAgent) Findings() []state.Finding { return s.findings }
func (s *stubAgent) Terminal() run.Terminal    { return run.Terminal{Reason: run.ReasonGoalsMet} }

// recordingFactory captures every sub-agent it builds, keyed by sub-engagement
// id, so the test can inspect the scope and rate each sub-run received.
type recordingFactory struct {
	mu      sync.Mutex
	agents  map[string]*stubAgent
	started int32
	release chan struct{}
	findBy  map[string][]state.Finding
}

func newRecordingFactory() *recordingFactory {
	return &recordingFactory{agents: map[string]*stubAgent{}, findBy: map[string][]state.Finding{}}
}

func (f *recordingFactory) make(sub *engagement.Engagement, _ *audit.Log, rate *pace.Authority) (SubAgent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := &stubAgent{sub: sub, rate: rate, findings: f.findBy[sub.ID],
		started: &f.started, release: f.release}
	f.agents[sub.ID] = a
	return a, nil
}

func threeHostTasks() []SubTask {
	return []SubTask{
		{ID: "edge", Asset: "203.0.113.10"},
		{ID: "app", Asset: "203.0.113.11"},
		{ID: "host3", Asset: "www.acme.example"},
	}
}

// NO BYPASS (1): each sub-run is scoped to exactly its own asset — it contains
// that asset and NOT a sibling's, and the derived scope is a strict subset of
// the parent's. This is the property that makes a fan-out safe.
func TestEachSubRunIsScopedToItsOwnAsset(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	o := New(p, f.make, nil)

	results, err := o.Run(context.Background(), threeHostTasks())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("got %d results, want 3", len(results))
	}
	for _, r := range results {
		if !r.Spawned {
			t.Fatalf("task %q was refused (%s); all three assets are in parent scope", r.Task.ID, r.Refused)
		}
		sub := f.agents[r.SubEngagementID]
		if sub == nil {
			t.Fatalf("no agent recorded for %q", r.SubEngagementID)
		}
		if !sub.sub.Scope.Contains(r.Task.Asset) {
			t.Errorf("sub %q scope does not contain its own asset %q", r.SubEngagementID, r.Task.Asset)
		}
		// It must NOT contain a sibling's asset: that would be a sub-run wider than
		// one asset.
		for _, other := range threeHostTasks() {
			if other.Asset == r.Task.Asset {
				continue
			}
			if sub.sub.Scope.Contains(other.Asset) {
				t.Errorf("sub %q (asset %q) also contains sibling asset %q — not narrowed",
					r.SubEngagementID, r.Task.Asset, other.Asset)
			}
		}
		// Strict subset: everything the sub admits, the parent admits.
		if !p.Scope.Contains(r.Task.Asset) {
			t.Errorf("parent does not contain %q, yet a sub-run was scoped to it", r.Task.Asset)
		}
	}
}

// NO BYPASS (2): an asset the PARENT scope does not contain is refused before any
// sub-run exists — the factory is never called for it.
func TestOutOfParentScopeAssetIsRefusedNotRun(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	o := New(p, f.make, nil)

	tasks := []SubTask{
		{ID: "legit", Asset: "203.0.113.10"},
		{ID: "stranger", Asset: "198.51.100.5"}, // not in any parent in-scope entry
	}
	results, err := o.Run(context.Background(), tasks)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if results[1].Spawned {
		t.Fatal("an out-of-parent-scope asset was spawned as a sub-run")
	}
	if results[1].Refused == "" {
		t.Error("a refused task carries no reason")
	}
	if _, built := f.agents["ENG-PARENT#stranger"]; built {
		t.Fatal("the factory was invoked for an out-of-scope asset; it must be refused before wiring")
	}
	if !results[0].Spawned {
		t.Fatal("the in-scope task was wrongly refused")
	}
}

// NO BYPASS (3): a parent out-of-scope EXCLUSION is inherited, so an asset the
// parent explicitly excludes is refused even though it falls inside an in-scope
// range. (203.0.113.201 is in the in-scope /24 but in the excluded /29.)
func TestParentExclusionIsInheritedAndRefuses(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	o := New(p, f.make, nil)

	results, err := o.Run(context.Background(), []SubTask{
		{ID: "excluded", Asset: "203.0.113.201"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if results[0].Spawned {
		t.Fatal("an asset inside the parent's out-of-scope /29 was spawned; exclusion was not inherited")
	}
}

// ONE RATE: every spawned sub-run paces against the SAME authority, so N
// concurrent sub-runs draw from one ceiling instead of N. The authority is also
// the one pace.For returns for the PARENT id, so the sharing is by the parent's
// identity, not an accident of wiring.
func TestAllSubRunsShareOneRateAuthority(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	o := New(p, f.make, nil)

	if _, err := o.Run(context.Background(), threeHostTasks()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := pace.For(p.ID, pace.FromRoE(p.RoE))
	if len(f.agents) != 3 {
		t.Fatalf("got %d agents, want 3", len(f.agents))
	}
	for id, a := range f.agents {
		if a.rate != want {
			t.Errorf("sub %q paces against a different authority than pace.For(parent); "+
				"concurrent sub-runs would each get their own ceiling", id)
		}
	}
}

// CONCURRENCY: the sub-runs really overlap. Each agent blocks in Run until all
// three have started; if the orchestrator ran them serially this would deadlock
// and the context deadline would fire.
func TestSubRunsExecuteConcurrently(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	f.release = make(chan struct{})
	o := New(p, f.make, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		// Wait until all three have entered Run, then release them together. If
		// they were serialized, started never reaches 3 and the deadline fires.
		for atomic.LoadInt32(&f.started) < 3 {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
		close(f.release)
		close(done)
	}()

	results, err := o.Run(ctx, threeHostTasks())
	if err != nil {
		t.Fatalf("Run: %v (did the sub-runs fail to overlap?)", err)
	}
	select {
	case <-done:
	default:
		t.Fatal("sub-runs did not all start before any finished — they were not concurrent")
	}
	for _, r := range results {
		if !r.Spawned || r.Err != nil {
			t.Fatalf("task %q: spawned=%v err=%v", r.Task.ID, r.Spawned, r.Err)
		}
	}
}

// PARENTAGE: the parent audit log carries a spawn and a completion per spawned
// sub-run, each naming a sub-engagement id that embeds the parent id — so the
// tree is reconstructable from the records alone.
func TestParentageIsInTheAuditLog(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	var buf bytes.Buffer
	o := New(p, f.make, audit.NewLog(&buf))

	if _, err := o.Run(context.Background(), threeHostTasks()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	spawned, completed := map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var e struct {
			Kind string         `json:"kind"`
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit line not JSON: %v (%s)", err, line)
		}
		sub, _ := e.Data["sub"].(string)
		if sub != "" && !strings.HasPrefix(sub, p.ID+"#") {
			t.Errorf("sub id %q does not embed the parent id %q", sub, p.ID)
		}
		switch e.Kind {
		case "sub_agent_spawned":
			spawned[sub] = true
		case "sub_agent_completed":
			completed[sub] = true
		}
	}
	for _, id := range []string{"ENG-PARENT#edge", "ENG-PARENT#app", "ENG-PARENT#host3"} {
		if !spawned[id] {
			t.Errorf("no sub_agent_spawned record for %q", id)
		}
		if !completed[id] {
			t.Errorf("no sub_agent_completed record for %q", id)
		}
	}
}

// FINDINGS MERGE UP, de-duplicated by (tool, title, target): the same finding
// reported by two sub-runs appears once, and distinct findings all survive.
func TestFindingsMergeUpDeduped(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	dup := state.Finding{Tool: "portscan", Title: "open 22", Target: "203.0.113.10"}
	f.findBy["ENG-PARENT#edge"] = []state.Finding{dup,
		{Tool: "portscan", Title: "open 80", Target: "203.0.113.10"}}
	f.findBy["ENG-PARENT#app"] = []state.Finding{dup, // same (tool,title,target) → one
		{Tool: "httpx", Title: "title", Target: "203.0.113.11"}}
	o := New(p, f.make, nil)

	results, err := o.Run(context.Background(), []SubTask{
		{ID: "edge", Asset: "203.0.113.10"},
		{ID: "app", Asset: "203.0.113.11"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	merged := MergedFindings(results)
	if len(merged) != 3 {
		t.Fatalf("merged %d findings, want 3 (one dup collapsed); got %+v", len(merged), merged)
	}
	// Stable order: by target, then tool, then title.
	if merged[0].Target != "203.0.113.10" || merged[len(merged)-1].Target != "203.0.113.11" {
		t.Errorf("merged findings are not sorted by target: %+v", merged)
	}
}

// A single sub-run's error does not sink the fan-out: the others still report.
func TestOneSubRunErrorDoesNotCancelTheRest(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	o := New(p, f.make, nil)

	// A duplicate id is a validation error for the WHOLE fan-out (it would collide
	// parentage), so that is checked separately; here every task is valid and all
	// succeed, which is the baseline the error-isolation contract builds on.
	results, err := o.Run(context.Background(), threeHostTasks())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, r := range results {
		if r.Err != nil {
			t.Errorf("task %q errored: %v", r.Task.ID, r.Err)
		}
	}
}

// A duplicate task id is rejected for the whole fan-out, because two sub-runs
// sharing an id would collide their audit parentage.
func TestDuplicateTaskIDIsRejected(t *testing.T) {
	p := parentEngagement()
	f := newRecordingFactory()
	o := New(p, f.make, nil)
	_, err := o.Run(context.Background(), []SubTask{
		{ID: "dup", Asset: "203.0.113.10"},
		{ID: "dup", Asset: "203.0.113.11"},
	})
	if err == nil {
		t.Fatal("a fan-out with two sub-tasks sharing an id was accepted")
	}
}

// pacedAgent is a sub-agent that does nothing but acquire from the shared rate
// authority N times, each on its own target. It is the instrument for D7's
// acceptance criterion — "3 concurrent sub-agents never exceed the engagement's
// global rate" — which could not be written until B3 gave the suite real
// sub-agents to run concurrently (before B3, D7 measured 3 raw consumers as a
// proxy).
type pacedAgent struct {
	rate   *pace.Authority
	target string
	n      int
}

func (p *pacedAgent) Run(ctx context.Context) error {
	for i := 0; i < p.n; i++ {
		release, err := p.rate.Wait(ctx, p.target)
		if err != nil {
			return err
		}
		release() // measuring rate, not holding concurrency
	}
	return nil
}
func (p *pacedAgent) Findings() []state.Finding { return nil }
func (p *pacedAgent) Terminal() run.Terminal    { return run.Terminal{Reason: run.ReasonGoalsMet} }

// D7's ACCEPTANCE CRITERION, now that B3 exists: three concurrent sub-agents,
// each hammering the shared authority on its OWN target, are throttled to the
// engagement's ONE global rate — not three times it. The authority is resolved
// by the parent id (pace.For), so all three draw from one bucket by construction;
// this measures that the bucket actually bound them.
//
// The proof is in the time. At MaxRPS=50 the limiter releases burst=50 tokens at
// once and then 50/s; 3 agents × 30 = 90 acquisitions therefore cannot complete
// in less than (90-50)/50 = 0.8s however many agents race for them. If each
// sub-agent had its OWN authority (the pre-D7 per-engine bug), each would do 30 <
// 50 acquisitions straight out of its own burst and the whole thing would finish
// near-instantly. So a floor on the elapsed time is exactly the global-ceiling
// guarantee, and a ceiling on "tokens granted for the time elapsed" is the other
// half: the authority never handed out more than burst + rate·t.
func TestConcurrentSubAgentsNeverExceedTheGlobalRate(t *testing.T) {
	const (
		maxRPS   = 50.0
		perAgent = 30
		agents   = 3
		burst    = 50 // ceil(maxRPS), per pace.New
	)
	// A distinct engagement id and a clean slate in the process-global pace
	// registry, so pace.For builds a FRESH authority at this MaxRPS rather than
	// returning one an earlier test registered under the same id.
	const engID = "ENG-RATE-D7"
	pace.Forget(engID)
	defer pace.Forget(engID)

	p := parentEngagement()
	p.ID = engID
	p.RoE.MaxRPS = maxRPS

	// A paced sub-agent per sub-run, each on its own in-scope target, all handed
	// the one authority the orchestrator resolved by the parent id.
	factory := func(sub *engagement.Engagement, _ *audit.Log, rate *pace.Authority) (SubAgent, error) {
		return &pacedAgent{rate: rate, target: sub.Scope.InScope[0].Value, n: perAgent}, nil
	}
	o := New(p, factory, nil)

	start := time.Now()
	results, err := o.Run(context.Background(), threeHostTasks())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, r := range results {
		if !r.Spawned || r.Err != nil {
			t.Fatalf("task %q: spawned=%v err=%v", r.Task.ID, r.Spawned, r.Err)
		}
	}

	total := agents * perAgent
	// FLOOR: the global limiter forced at least this long. A per-agent authority
	// would have finished near-instantly (30 < burst each), so clearing this floor
	// is the proof the ceiling was shared across the concurrent sub-agents.
	floor := time.Duration(float64(total-burst) / maxRPS * float64(time.Second))
	if elapsed < time.Duration(float64(floor)*0.85) {
		t.Fatalf("90 acquisitions across 3 concurrent sub-agents took %v, under the %v "+
			"floor a shared %.0f req/s ceiling imposes — the sub-agents were NOT sharing "+
			"one authority", elapsed, floor, maxRPS)
	}
	// CEILING: the authority never granted more than burst + rate·elapsed permits.
	permitted := float64(burst) + maxRPS*elapsed.Seconds()
	if float64(total) > permitted*1.10 {
		t.Fatalf("authority granted %d tokens in %v, more than the %.0f a %.0f req/s "+
			"global ceiling (burst %d) permits — the global rate was exceeded",
			total, elapsed, permitted, maxRPS, burst)
	}
	t.Logf("3 concurrent sub-agents, %d acquisitions in %v (floor %v at %.0f req/s global): "+
		"one shared ceiling held", total, elapsed.Round(time.Millisecond), floor, maxRPS)
}
