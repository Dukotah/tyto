package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/bountygate"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/governor"
	"github.com/dukotah/tyto/internal/hunt"
	"github.com/dukotah/tyto/internal/state"
)

func testProgram(stance engagement.ScanStance) engagement.Program {
	return engagement.Program{
		Platform:          "hackerone",
		Name:              "Example",
		Handle:            "dukotah",
		PolicyURL:         "https://example.com/policy",
		PolicyHash:        engagement.PolicyHash([]byte("policy text")),
		PolicyCapturedOn:  "2026-12-03",
		AutomatedScanning: stance,
		MaxRPS:            1,
		MaxConcurrent:     2,
		RequiredHeaders:   map[string]string{"X-Bug-Bounty": "<handle>"},
	}
}

func testBountyEngagement(stance engagement.ScanStance) *engagement.Engagement {
	p := testProgram(stance)
	return &engagement.Engagement{
		ID:     "bounty-test",
		Client: "self-directed",
		Mode:   "bounty",
		Authorization: engagement.Authorization{
			Mode:         "self-attested",
			AuthorizedBy: "operator",
			AgreementRef: "program policy",
		},
		Scope:   engagement.Scope{InScope: []engagement.Target{{Type: "domain", Value: "example.com"}}},
		RoE:     engagement.RoE{MaxRisk: "medium"},
		Program: &p,
	}
}

// The arsenal available in bounty mode is filtered by CONSTRUCTION: a tool past
// the proof-only ceiling is never registered, so no planner can name it.
func TestBountyRegistryWithholdsTheCeilingTools(t *testing.T) {
	eng := testBountyEngagement(engagement.StanceAllowed)
	gate, ok := bountygate.For(eng)
	if !ok {
		t.Fatal("expected a gate for a bounty engagement")
	}
	full := defaultRegistry()
	filtered, denied, err := bountyRegistry(full, gate)
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.Names()) == 0 {
		t.Fatal("bounty mode must leave a usable arsenal")
	}
	if len(filtered.Names()) >= len(full.Names()) {
		t.Fatalf("bounty mode must withhold something: %d of %d", len(filtered.Names()), len(full.Names()))
	}
	for _, name := range []string{"metasploit", "shell", "cmdexec", "hydra", "kerberoast", "sqlmapadapter"} {
		if _, ok := filtered.Get(name); ok {
			t.Fatalf("%s must not be registered in bounty mode", name)
		}
		// Only a tool the full registry actually carries can be reported as
		// withheld; the rest are simply not part of this build's arsenal.
		if _, present := full.Get(name); present && denied[name] == "" {
			t.Fatalf("%s must be reported as withheld, with a reason", name)
		}
	}
	// The payable-class arsenal has to survive, or the lane cannot find anything.
	for _, name := range []string{"subfinder", "httpprobe", "subtakeover", "dotgit", "secretscan", "templatescan", "webdiscover"} {
		if _, ok := filtered.Get(name); !ok {
			t.Fatalf("%s is a payable breadth class and must stay available (denied: %q)", name, denied[name])
		}
	}
}

// The gate's "light classes" must cover exactly what the deterministic sweep
// emits, or a restricted program would produce a sweep that cannot run.
func TestRestrictedStancePermitsEverythingHuntEmits(t *testing.T) {
	eng := testBountyEngagement(engagement.StanceRestricted)
	gate, _ := bountygate.For(eng)
	reg := defaultRegistry()

	st := state.New()
	st.AddAsset(&state.Asset{ID: "a1", Type: "host", Value: "www.example.com", Attrs: map[string]string{"live": "true"}, FirstSeen: time.Now()})
	st.AddAsset(&state.Asset{ID: "a2", Type: "host", Value: "api.example.com", Attrs: map[string]string{"status_code": "200"}, FirstSeen: time.Now()})

	plan := hunt.Plan(st, eng.Scope, nil, hunt.Options{})
	if len(plan) == 0 {
		t.Fatal("the sweep planned nothing; the fixture is wrong")
	}
	seen := map[string]bool{}
	for _, a := range plan {
		if hunt.IsNote(a) || seen[a.Tool] {
			continue
		}
		seen[a.Tool] = true
		tl, ok := reg.Get(a.Tool)
		if !ok {
			t.Fatalf("the sweep emitted %q, which is not in the registry", a.Tool)
		}
		if d := gate.Tool(tl.Name(), tl.Category(), tl.MaxRisk()); !d.Allowed {
			t.Fatalf("the sweep emits %q but a restricted program would deny it: %s", a.Tool, d.Reason)
		}
	}
	if len(seen) < 3 {
		t.Fatalf("expected the sweep to exercise several classes, saw %v", seen)
	}
}

// Bounty mode must refuse rather than degrade when a program bans automated
// scanning, and must install the marker when it does start.
func TestStartBountyModeRefusesAProhibitedProgram(t *testing.T) {
	eng := testBountyEngagement(engagement.StanceProhibited)
	var out bytes.Buffer
	_, closeFn, err := startBountyMode(eng, governor.Caps{}, "", &out)
	if closeFn != nil {
		closeFn()
	}
	if err == nil {
		t.Fatal("a program that prohibits automated scanning must refuse an unattended start")
	}
	if !strings.Contains(err.Error(), "prohibits automated scanning") {
		t.Fatalf("the refusal must name the reason, got %v", err)
	}
}

func TestStartBountyModeInstallsMarkerAndBudget(t *testing.T) {
	eng := testBountyEngagement(engagement.StanceRestricted)
	var out bytes.Buffer
	caps := bountyCaps(*eng.Program, time.Hour, 100, 10*time.Minute)
	if caps.MaxRPSPerHost != 1 || caps.MaxConcurrent != 2 {
		t.Fatalf("the program's published ceilings must drive the budget: %+v", caps)
	}
	bm, closeFn, err := startBountyMode(eng, caps, "", &out)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if bm.Marker() != "X-Bug-Bounty: dukotah" {
		t.Fatalf("marker not installed as expected: %q", bm.Marker())
	}
	if governor.Installed() != bm.Gov {
		t.Fatal("the budget must be installed process-wide")
	}
	printed := out.String()
	for _, want := range []string{"bounty mode:", "X-Bug-Bounty: dukotah", "max_rps=1"} {
		if !strings.Contains(printed, want) {
			t.Fatalf("startup output should state %q:\n%s", want, printed)
		}
	}
	closeFn()
	if governor.Installed() != nil {
		t.Fatal("close must restore the transports")
	}
}

// A profile with no identifying header can never reach the transport: the
// engagement fails to load, and the installer refuses too.
func TestBountyModeWithoutAMarkerCannotStart(t *testing.T) {
	eng := testBountyEngagement(engagement.StanceRestricted)
	eng.Program.RequiredHeaders = nil
	var out bytes.Buffer
	_, closeFn, err := startBountyMode(eng, governor.Caps{}, "", &out)
	if closeFn != nil {
		closeFn()
	}
	if err == nil {
		t.Fatal("bounty mode with no identifying header must refuse to start")
	}
}

func TestStartBountyModeResumesAndRefusesASpentBudget(t *testing.T) {
	eng := testBountyEngagement(engagement.StanceRestricted)
	cpPath := filepath.Join(t.TempDir(), "cp.json")
	if err := governor.WriteCheckpoint(cpPath, governor.Checkpoint{
		EngagementID: eng.ID,
		DoneKeys:     []string{"k1", "k2"},
		Requests:     40,
		Elapsed:      10 * time.Minute,
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	bm, closeFn, err := startBountyMode(eng, governor.Caps{MaxRequests: 100, Wall: time.Hour}, cpPath, &out)
	if err != nil {
		t.Fatal(err)
	}
	if len(bm.Prior.DoneKeys) != 2 {
		t.Fatalf("resume must carry the completed keys, got %v", bm.Prior.DoneKeys)
	}
	if bm.Gov.Caps().MaxRequests != 60 {
		t.Fatalf("a resumed leg must inherit the SHRUNK budget, got %d", bm.Gov.Caps().MaxRequests)
	}
	if !strings.Contains(out.String(), "resuming:") {
		t.Fatalf("resume should be stated out loud:\n%s", out.String())
	}
	closeFn()

	// A checkpoint that already spent the whole budget must refuse another leg.
	if err := governor.WriteCheckpoint(cpPath, governor.Checkpoint{EngagementID: eng.ID, Requests: 100}); err != nil {
		t.Fatal(err)
	}
	_, closeFn2, err := startBountyMode(eng, governor.Caps{MaxRequests: 100}, cpPath, &out)
	if closeFn2 != nil {
		closeFn2()
	}
	if err == nil {
		t.Fatal("a spent budget must refuse another unattended leg")
	}
}

func TestFinishBountyWritesCheckpointAndDigest(t *testing.T) {
	eng := testBountyEngagement(engagement.StanceRestricted)
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "cp.json")
	digestPath := filepath.Join(dir, "digest.md")

	var out bytes.Buffer
	bm, closeFn, err := startBountyMode(eng, governor.Caps{MaxRequests: 10}, "", &out)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	bm.Gov.Stop("request cap reached (10)")

	st := state.New()
	st.AddAsset(&state.Asset{ID: "a1", Type: "host", Value: "www.example.com", FirstSeen: time.Now()})
	finishBounty(bm, st, []string{"k1"}, cpPath, digestPath, &out)

	cp, ok, err := governor.LoadCheckpoint(cpPath)
	if err != nil || !ok {
		t.Fatalf("checkpoint must be written: %v/%v", err, ok)
	}
	if len(cp.DoneKeys) != 1 || cp.StoppedBecause == "" {
		t.Fatalf("checkpoint must record the done keys and why it stopped: %+v", cp)
	}
	data, err := os.ReadFile(digestPath)
	if err != nil {
		t.Fatal(err)
	}
	digest := string(data)
	for _, want := range []string{"Unattended run digest", "request cap reached (10)", "What it did NOT finish", "X-Bug-Bounty: dukotah"} {
		if !strings.Contains(digest, want) {
			t.Fatalf("digest must contain %q:\n%s", want, digest)
		}
	}
}

// A client pentest must be completely unaffected: no marker, no budget, no
// filtered arsenal.
func TestPentestEngagementIsUntouched(t *testing.T) {
	eng := &engagement.Engagement{ID: "p1", Client: "acme", Mode: "pentest"}
	if eng.BountyMode() {
		t.Fatal("a pentest engagement must not be in bounty mode")
	}
	if _, ok := bountygate.For(eng); ok {
		t.Fatal("no bounty ceiling applies to a client pentest")
	}
	if governor.Installed() != nil {
		t.Fatal("no budget should be installed")
	}
}
