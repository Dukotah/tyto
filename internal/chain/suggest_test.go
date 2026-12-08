package chain

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// The measured gap synthesis exists to close: driven by a HAND-WRITTEN chain
// file the engine crosses five capability tiers; running unattended it stops at
// foothold. Nothing turned "what this run observed" into "the next rungs worth
// attempting". These tests are about that translation, and about the properties
// that keep a wrong proposal harmless.

func fd(tool, title, target, param string) state.Finding {
	return state.Finding{Tool: tool, Title: title, Target: target, Param: param,
		Severity: state.SeverityHigh, Validated: true}
}

func TestSuggestProposesTheLadderFromAConfirmedInjection(t *testing.T) {
	c := Suggest(Facts{
		Findings: []state.Finding{
			fd("webinject", "Command injection in parameter host", "http://10.0.0.5:8081/diag?host=127.0.0.1", "host"),
			fd("cmdexec", "Remote command execution via parameter host", "http://10.0.0.5:8081/diag?host=127.0.0.1", "host"),
		},
	}, SuggestOptions{})

	if len(c.Stages) == 0 {
		t.Fatal("a confirmed injection produced no proposal at all")
	}
	tools := map[string]bool{}
	var sessionStage *Stage
	for _, s := range c.Stages {
		tools[s.Action.Tool] = true
		if s.Action.Params["op"] == "open" {
			sessionStage = s
		}
	}
	if !tools["cmdexec"] {
		t.Error("an injection webinject confirmed was not proposed for exploitation")
	}
	if sessionStage == nil {
		t.Fatal("proven command execution was not proposed as a session: that is the rung " +
			"between 'we proved RCE' and 'we worked in it'")
	}
	// The session reuses the SAME hole, with the parameter's own value intact.
	iu := sessionStage.Action.Params["inject_url"]
	if !strings.Contains(iu, "TYTOCMD") {
		t.Errorf("inject_url has no command marker: %q", iu)
	}
	if !strings.Contains(iu, "host=127.0.0.1TYTOCMD") {
		t.Errorf("inject_url did not keep the parameter's original value, so the vulnerable "+
			"code path may not behave as it did when the hole was found: %q", iu)
	}
	// And the enumeration stage REQUIRES the session, so it is skipped rather
	// than fired at the target if the session stage failed.
	var enum *Stage
	for _, s := range c.Stages {
		if s.Action.Params["op"] == "run" {
			enum = s
		}
	}
	if enum == nil {
		t.Fatal("no enumeration stage was proposed")
	}
	if len(enum.Requires) == 0 || enum.Requires[0].Kind != KindSessionAs {
		t.Errorf("the enumeration stage does not require the session: %+v", enum.Requires)
	}
}

// Every stage must carry a proof pattern and a target the run already knew.
// Those two properties are what make an opportunistic proposal safe.
func TestEveryProposedStageIsProofGatedAndTargetsAKnownAsset(t *testing.T) {
	c := Suggest(Facts{
		Findings: []state.Finding{
			fd("webinject", "Command injection in parameter host", "http://10.0.0.5:8081/diag?host=1", "host"),
			fd("webinject", "SQL injection (error-based) in parameter id", "http://10.0.0.5:8081/item?id=1", "id"),
			fd("cmdexec", "Remote command execution via parameter host", "http://10.0.0.5:8081/diag?host=1", "host"),
			fd("infoleak", "Internal infrastructure disclosed by unauthenticated /status", "http://10.0.0.5:8081/status", ""),
		},
		Assets: []*state.Asset{
			{Type: "service", Value: "10.0.0.9", FoundBy: "infoleak", Attrs: map[string]string{"port": "8082"}},
		},
	}, SuggestOptions{})

	if len(c.Stages) < 4 {
		t.Fatalf("only %d stages proposed from four exploitable findings", len(c.Stages))
	}
	for _, s := range c.Stages {
		if strings.TrimSpace(s.Proof) == "" {
			t.Errorf("stage %s has no proof pattern: a stage that cannot fail its own claim "+
				"would grant a capability on a tool's success flag alone", s.ID)
		}
		if strings.TrimSpace(s.Action.Target) == "" {
			t.Errorf("stage %s has no target", s.ID)
		}
		if !strings.Contains(s.Action.Target, "10.0.0.5") && !strings.Contains(s.Action.Target, "10.0.0.9") {
			t.Errorf("stage %s targets %q, which is not an asset this run holds — synthesis "+
				"must not be able to name anything new", s.ID, s.Action.Target)
		}
		if strings.TrimSpace(s.Action.Rationale) == "" {
			t.Errorf("stage %s has no rationale, and the audit log records one per action", s.ID)
		}
	}
	// It must Validate as a real chain: an unknown tool, an unknown capability
	// kind or an uncompilable proof regexp is refused by Load/Validate, and a
	// synthesised chain that cannot load is useless.
	if err := c.Validate(); err != nil {
		t.Fatalf("the synthesised chain does not validate: %v", err)
	}
}

func TestSuggestSkipsWhatTheLedgerAlreadyHolds(t *testing.T) {
	facts := Facts{Findings: []state.Finding{
		fd("webinject", "Command injection in parameter host", "http://10.0.0.5:8081/diag?host=1", "host"),
	}}
	before := Suggest(facts, SuggestOptions{})

	led := NewLedger()
	led.Grant(Capability{Kind: KindCommandExec, Target: "10.0.0.5"})
	facts.Held = led
	after := Suggest(facts, SuggestOptions{})

	if len(after.Stages) >= len(before.Stages) {
		t.Fatalf("a capability already held did not remove its stage (%d -> %d): re-proving a "+
			"crossing adds nothing and would make depth look like progress",
			len(before.Stages), len(after.Stages))
	}
	if len(before.Stages) == 0 {
		t.Fatal("the fixture proposed nothing to begin with")
	}
}

// A HELD SESSION CAPABILITY IS NOT A LIVE SESSION, and synthesis has to know
// the difference. The ledger records that this run PROVED it can hold a shell;
// a session itself is live process state, so a later chain in a later process
// must open its own. A proposal that used a session name nothing had opened
// would name a session that does not exist.
//
// So a bare held capability, with nothing in the facts saying how the session
// was obtained, proposes nothing — and that is the honest answer.
func TestAHeldSessionCapabilityAloneProposesNothing(t *testing.T) {
	led := NewLedger()
	led.Grant(Capability{Kind: KindSessionAs, Subject: "svc-deploy", Target: "10.0.0.5"})
	c := Suggest(Facts{Held: led}, SuggestOptions{})
	if len(c.Stages) != 0 {
		for _, s := range c.Stages {
			t.Logf("  %s -> %s %v", s.ID, s.Action.Tool, s.Action.Params)
		}
		t.Fatal("a capability with no way to re-open the session produced stages that would " +
			"name a session nothing had opened")
	}
}

// With the finding that produced the session still in the facts, the full rung
// set is proposed — session, enumeration, escalation — and the escalation's
// command is CARRIED out of the enumeration rather than guessed.
func TestSuggestProposesSessionEnumerationAndEscalationTogether(t *testing.T) {
	led := NewLedger()
	led.Grant(Capability{Kind: KindCommandExec, Target: "127.0.0.1"})
	c := Suggest(Facts{
		Held: led,
		Findings: []state.Finding{
			{Tool: "cmdexec", Title: "Remote command execution via parameter host",
				Target: "http://127.0.0.1:8081/diag?host=127.0.0.2", Validated: true},
		},
	}, SuggestOptions{})

	var open, enum, privesc *Stage
	for _, s := range c.Stages {
		switch {
		case s.Action.Params["op"] == "open":
			open = s
		case strings.Contains(s.Action.Params["command"], "sudo -n -l"):
			enum = s
		case strings.Contains(s.Action.Params["command"], "${sudo_command}"):
			privesc = s
		}
	}
	if open == nil || enum == nil || privesc == nil {
		for _, s := range c.Stages {
			t.Logf("  %s -> %v", s.ID, s.Action.Params)
		}
		t.Fatal("the three rungs that follow a proven injection were not all proposed")
	}
	// The session open is proposed even though command_exec is already held: a
	// live session cannot be inherited from a previous process.
	if open.Action.Params["session"] == "" {
		t.Error("the session stage has no name")
	}
	// Every stage that USES the session names the SAME one.
	if enum.Action.Params["session"] != open.Action.Params["session"] ||
		privesc.Action.Params["session"] != open.Action.Params["session"] {
		t.Errorf("the stages disagree about the session name: open=%q enum=%q privesc=%q",
			open.Action.Params["session"], enum.Action.Params["session"],
			privesc.Action.Params["session"])
	}
	// The escalation command is carried, and the carry rule reads sudoers
	// syntax rather than any particular target's text.
	var carried bool
	for _, cr := range enum.Carries {
		if cr.Name == "sudo_command" && strings.Contains(cr.Pattern, "NOPASSWD") {
			carried = true
		}
	}
	if !carried {
		t.Errorf("the enumeration carries no sudo command out: %+v", enum.Carries)
	}
	if !strings.Contains(privesc.Proof, "uid=0") {
		t.Errorf("the escalation's proof does not demand root: %q", privesc.Proof)
	}
	// And ordering holds: open, then enumerate, then escalate.
	idx := map[string]int{}
	for i, s := range c.Stages {
		idx[s.ID] = i
	}
	if !(idx[open.ID] < idx[enum.ID] && idx[enum.ID] < idx[privesc.ID]) {
		t.Errorf("the rungs are out of order: open=%d enum=%d privesc=%d",
			idx[open.ID], idx[enum.ID], idx[privesc.ID])
	}
}

// A chain file is read, diffed and committed. A recovered password written into
// one is a credential leak with a filename on it.
func TestSuggestNeverInlinesARecoveredSecret(t *testing.T) {
	c := Suggest(Facts{
		Creds: []state.Credential{{Username: "svc-deploy", Secret: "correct-horse-battery", Target: "10.0.0.5:22"}},
		Assets: []*state.Asset{
			{Type: "service", Value: "10.0.0.5", Attrs: map[string]string{"service": "ssh", "port": "22"}},
		},
	}, SuggestOptions{})

	if len(c.Stages) == 0 {
		t.Fatal("a recovered credential for a known ssh service proposed nothing")
	}
	for _, s := range c.Stages {
		for k, v := range s.Action.Params {
			if strings.Contains(v, "correct-horse-battery") {
				t.Fatalf("the secret was inlined into param %q of stage %s", k, s.ID)
			}
		}
	}
	found := false
	for _, s := range c.Stages {
		if s.Action.Params["password"] == "${password}" {
			found = true
		}
	}
	if !found {
		t.Error("the credentialed stage does not reference the secret as carried state")
	}
}

func TestSuggestOnNothingProposesNothing(t *testing.T) {
	c := Suggest(Facts{}, SuggestOptions{})
	if len(c.Stages) != 0 {
		t.Fatalf("synthesis invented %d stages from no facts", len(c.Stages))
	}
	if c.ID == "" {
		t.Error("even an empty proposal needs an id")
	}
}

// A target cannot steer synthesis by choosing what to say: the mapping keys on
// tyto's OWN finding vocabulary, and finding text from a target is quarantined
// untrusted input.
func TestSuggestIgnoresAttackerSuppliedVocabulary(t *testing.T) {
	c := Suggest(Facts{Findings: []state.Finding{
		// A hostile page title that a recon tool mined, carrying words that
		// would trigger rules 1 and 2 if the tool name were not checked.
		{Tool: "webcheck", Title: "Command injection in parameter x / SQL injection (error-based)",
			Target: "http://10.0.0.5/", Validated: true},
	}}, SuggestOptions{})
	if len(c.Stages) != 0 {
		t.Fatalf("a finding from a recon tool steered synthesis into %d exploitation stage(s); "+
			"only the adapter that actually proves a class may trigger its follow-up", len(c.Stages))
	}
}

func TestSuggestRespectsMaxStages(t *testing.T) {
	var findings []state.Finding
	for _, h := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"} {
		findings = append(findings,
			fd("webinject", "Command injection in parameter host", "http://"+h+"/diag?host=1", "host"),
			fd("cmdexec", "Remote command execution via parameter host", "http://"+h+"/diag?host=1", "host"))
	}
	c := Suggest(Facts{Findings: findings}, SuggestOptions{MaxStages: 3})
	if len(c.Stages) != 3 {
		t.Fatalf("MaxStages=3 produced %d stages", len(c.Stages))
	}
}

// TestSuggestAlwaysProducesALoadableChain is a regression test for the first
// real run of synthesis against a live sweep: the segmented lab discloses two
// services on each internal host, and two stages whose ids both reduced to the
// host collided. Validate refuses a duplicate stage id, so the proposal was a
// file the operator could not run — a synthesiser whose output does not load is
// worse than none, because the failure surfaces three steps later.
func TestSuggestAlwaysProducesALoadableChain(t *testing.T) {
	c := Suggest(Facts{
		Findings: []state.Finding{
			fd("infoleak", "Internal infrastructure disclosed by unauthenticated /status", "http://127.0.0.1:8081/status", ""),
		},
		Assets: []*state.Asset{
			{Type: "host", Value: "127.0.0.2", FoundBy: "infoleak"},
			{Type: "service", Value: "127.0.0.2", FoundBy: "infoleak", Attrs: map[string]string{"port": "8082"}},
			{Type: "host", Value: "127.0.0.3", FoundBy: "infoleak"},
			{Type: "service", Value: "127.0.0.3", FoundBy: "infoleak", Attrs: map[string]string{"port": "8083"}},
		},
	}, SuggestOptions{})

	if err := c.Validate(); err != nil {
		t.Fatalf("the proposal does not load: %v", err)
	}
	ids := map[string]bool{}
	for _, s := range c.Stages {
		if ids[s.ID] {
			t.Errorf("duplicate stage id %q", s.ID)
		}
		ids[s.ID] = true
	}
	// A service with a port is the better proposal, and the bare host it sits on
	// must not also be proposed: two stages reaching the same place is noise in
	// a file somebody has to read.
	if len(c.Stages) != 2 {
		for _, s := range c.Stages {
			t.Logf("  %s -> %s", s.ID, s.Action.Target)
		}
		t.Fatalf("two disclosed hosts with one service each produced %d stages, want 2", len(c.Stages))
	}
	for _, s := range c.Stages {
		if !strings.Contains(s.Action.Target, ":80") {
			t.Errorf("stage %s targets %q — the port is where the service actually answers",
				s.ID, s.Action.Target)
		}
	}
}

// TestSuggestStripsAProbePayloadFromTheTargetItInherits is the second defect the
// first real synthesis run exposed, and the subtler one.
//
// An adapter's finding Target is the URL it PROBED WITH, so a webinject
// command-injection finding reads /diag?host=127.0.0.2%3Bid — the payload is in
// it. Handing that to cmdexec appends a second payload to a value that already
// ends in one, and the stage fails for a reason that has nothing to do with the
// target. Worse, most adapters leave Finding.Param empty (the parameter name is
// in the title), so cleaning only the named parameter did nothing at all.
func TestSuggestStripsAProbePayloadFromTheTargetItInherits(t *testing.T) {
	c := Suggest(Facts{Findings: []state.Finding{
		// Exactly the shape a real run produces: no Param, payload in the URL.
		{Tool: "webinject", Title: "Command injection in parameter host",
			Target: "http://127.0.0.1:8081/diag?host=127.0.0.2%3Bid", Validated: true},
	}}, SuggestOptions{})

	if len(c.Stages) != 1 {
		t.Fatalf("want 1 stage, got %d", len(c.Stages))
	}
	tgt := c.Stages[0].Action.Target
	for _, payload := range []string{";", "%3B", "id"} {
		if strings.Contains(tgt, payload) {
			t.Errorf("the proposed target still carries the probe payload (%q): %q", payload, tgt)
		}
	}
	// The LEGITIMATE value survives: /diag?host= reaches a shell-out because it
	// looks like a host, so the next stage should send the request the
	// application would accept.
	if !strings.Contains(tgt, "host=127.0.0.2") {
		t.Errorf("the legitimate parameter value was not kept: %q", tgt)
	}
}

// TestSuggestDirectsTheExploitCommand: cmdexec with no params.command runs its
// own recon set and returns a SUMMARY as its Output — "1 parameter(s) with RCE"
// — which no honest proof pattern matches. The stage then fails having actually
// proved the RCE, which is the worst of both: the target was touched and the
// operator learned nothing. The first synthesis run against the segmented lab
// did exactly this.
func TestSuggestDirectsTheExploitCommand(t *testing.T) {
	c := Suggest(Facts{Findings: []state.Finding{
		{Tool: "webinject", Title: "Command injection in parameter host",
			Target: "http://127.0.0.1:8081/diag?host=127.0.0.2", Validated: true},
	}}, SuggestOptions{})
	if len(c.Stages) != 1 {
		t.Fatalf("want 1 stage, got %d", len(c.Stages))
	}
	cmd := c.Stages[0].Action.Params["command"]
	if cmd == "" {
		t.Fatal("the exploit stage passes no directed command, so its output cannot satisfy its own proof")
	}
	if cmd != "id" {
		t.Errorf("directed command = %q; want a read-only identity command", cmd)
	}
}

// TestSuggestOrdersGrantsBeforeTheStagesThatNeedThem is the third defect a real
// run exposed. The second pass proposed "enumerate what this identity can reach"
// (requires session_as) ABOVE "hold the proven execution open as a session"
// (grants session_as), because "s-enum" sorts before "s-session". The
// precondition check in front of every stage would then skip the enumeration
// for a capability granted one stage later — a proposal that defeats itself.
func TestSuggestOrdersGrantsBeforeTheStagesThatNeedThem(t *testing.T) {
	led := NewLedger()
	led.Grant(Capability{Kind: KindCommandExec, Target: "127.0.0.1"})
	c := Suggest(Facts{
		Held: led,
		Findings: []state.Finding{
			{Tool: "cmdexec", Title: "Remote command execution via parameter host",
				Target: "http://127.0.0.1:8081/diag?host=127.0.0.2", Validated: true},
		},
	}, SuggestOptions{})

	pos := map[string]int{}
	for i, s := range c.Stages {
		for _, g := range s.Gains {
			pos["grants:"+string(g.Kind)] = i
		}
		for _, r := range s.Requires {
			if _, seen := pos["needs:"+string(r.Kind)]; !seen {
				pos["needs:"+string(r.Kind)] = i
			}
		}
	}
	g, okG := pos["grants:"+string(KindSessionAs)]
	n, okN := pos["needs:"+string(KindSessionAs)]
	if !okG || !okN {
		t.Skipf("fixture did not produce both halves: %+v", pos)
	}
	if g > n {
		for i, s := range c.Stages {
			t.Logf("  %d %s requires=%v gains=%v", i, s.ID, s.Requires, s.Gains)
		}
		t.Fatal("the stage that grants the session sorts after the stage that needs it")
	}
}

// TestParamOfReadsTheTitleWhenTheFieldIsEmpty: most adapters leave
// Finding.Param empty and put the parameter in the title instead, which is why
// the session rule never fired on a real run until this existed.
func TestParamOfReadsTheTitleWhenTheFieldIsEmpty(t *testing.T) {
	cases := map[string]string{
		"Remote command execution via parameter host": "host",
		"Command injection in parameter q":            "q",
		"SQL injection (error-based) in parameter id": "id",
		"Nothing about a parameter here":              "",
	}
	for title, want := range cases {
		if got := paramOf(state.Finding{Title: title}); got != want {
			t.Errorf("paramOf(%q) = %q, want %q", title, got, want)
		}
	}
	// The structured field wins when it is set.
	if got := paramOf(state.Finding{Param: "real", Title: "... parameter decoy"}); got != "real" {
		t.Errorf("paramOf preferred the title over the field: %q", got)
	}
}

// TestSuggestOnlyProposesArmedTools: the chain runner refuses a chain naming an
// unknown tool as a WHOLE — one unarmed stage discards every other stage with
// it — so a proposal that names a tool this build does not have is worse than a
// shorter one.
func TestSuggestOnlyProposesArmedTools(t *testing.T) {
	facts := Facts{Findings: []state.Finding{
		fd("webinject", "Command injection in parameter host", "http://10.0.0.5/diag?host=1", "host"),
		fd("webinject", "SQL injection (error-based) in parameter id", "http://10.0.0.5/item?id=1", "id"),
	}}
	all := Suggest(facts, SuggestOptions{})
	if len(all.Stages) < 2 {
		t.Fatalf("fixture proposed %d stages", len(all.Stages))
	}

	// Only cmdexec is armed: the sqliexploit stage must not be proposed.
	facts.Armed = map[string]bool{"cmdexec": true}
	some := Suggest(facts, SuggestOptions{})
	for _, s := range some.Stages {
		if s.Action.Tool != "cmdexec" {
			t.Errorf("proposed unarmed tool %q in stage %s", s.Action.Tool, s.ID)
		}
	}
	if len(some.Stages) == 0 {
		t.Error("filtering removed everything, including the armed tool")
	}

	// An empty armed set proposes nothing at all, rather than a chain that
	// cannot load.
	facts.Armed = map[string]bool{}
	if none := Suggest(facts, SuggestOptions{}); len(none.Stages) != 0 {
		t.Errorf("an empty arsenal proposed %d stage(s)", len(none.Stages))
	}
}
