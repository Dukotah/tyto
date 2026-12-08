package reqsmuggle

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/mcpsrv"
	"github.com/dukotah/tyto/internal/tool"
)

// This file closes the gap the build lane and the audit both named: nothing had
// ever driven this adapter through the real Scope Guard, the real durable
// approval queue and a real approve:true relay. Everything before it measured
// the adapter by calling Execute directly, which is exactly the measurement that
// cannot catch a tool the guard refuses or a gate nothing can clear.
//
// It registers the adapter in a registry of its own — cmd/tyto/wiring.go belongs
// to the integrator and is untouched — and mirrors the RoE of
// proving-ground/lab-smuggle.engagement.yaml. The target is the Go two-hop pair,
// so the test needs no python lab and no fixed port.

func e2eEngagement(allowed []string, maxRisk string) *engagement.Engagement {
	return &engagement.Engagement{
		ID:     "ENG-SMUGGLE-E2E",
		Client: "desync lab (loopback)",
		// mode self-attested, exactly as proving-ground/lab-smuggle.engagement.yaml
		// has it. It matters more now than it did: with the category raised to
		// exploit, guard.requiresAuthorization applies, and a CLIENT engagement
		// (mode pentest, no verified grant covering the target at this tier) is
		// denied with authorization_required before approval is ever reached —
		// approve:true does not substitute for a grant. That is the guard working,
		// and it is a real operating note for anyone pointing this at a client.
		Authorization: engagement.Authorization{AuthorizedBy: "Operator", AgreementRef: "SELF",
			Mode: "self-attested"},
		Scope: engagement.Scope{
			InScope: []engagement.Target{{Type: engagement.TargetIP, Value: "127.0.0.1"}},
		},
		RoE: engagement.RoE{
			MaxRisk:             maxRisk,
			AllowedCategories:   allowed,
			ForbiddenCategories: []string{"dos", "post-exploit", "identity"},
		},
	}
}

func e2eServer(t *testing.T, eng *engagement.Engagement) (*mcpsrv.Server, *bytes.Buffer, *approval.Queue) {
	t.Helper()
	reg := tool.NewRegistry()
	reg.MustRegister(New())
	snap := map[string]guard.ToolMeta{}
	for _, tl := range reg.All() {
		snap[tl.Name()] = guard.ToolMeta{Category: tl.Category(), MaxRisk: tl.MaxRisk()}
	}
	q, err := approval.Open(filepath.Join(t.TempDir(), "approvals.json"))
	if err != nil {
		t.Fatalf("approval.Open: %v", err)
	}
	var sink bytes.Buffer
	srv := mcpsrv.New(eng, reg, guard.New(eng, snap, nil), audit.NewLog(&sink)).WithApprovals(q)
	return srv, &sink, q
}

func e2eArgs(target string) map[string]any {
	params := map[string]any{}
	for k, v := range fastParams(nil) {
		params[k] = v
	}
	return map[string]any{"tool": "reqsmuggle", "target": target,
		"params": params, "rationale": "prove or refute a framing disagreement"}
}

var aprID = regexp.MustCompile(`apr-[A-Za-z0-9_-]+`)

// TestEndToEndThroughGuardApprovalAndExecute is the measurement the answer key's
// three frontier classes actually depend on: gate first, then run on an explicit
// approval, then a real finding.
func TestEndToEndThroughGuardApprovalAndExecute(t *testing.T) {
	target := startPair(t, policy{}, policy{te: strictTE})
	srv, sink, q := e2eServer(t, e2eEngagement([]string{"recon", "scan", "exploit"}, "high"))

	// 1. Unapproved: the ApprovalGater must stop it before any ambiguous byte
	// goes out, and the gate must be a durable request, not an error.
	out, isErr := srv.Call(context.Background(), "tyto_execute", e2eArgs(target))
	if isErr {
		t.Fatalf("a gate is not an error: %q", out)
	}
	if !strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("an ambiguous probe ran WITHOUT approval: %q", out)
	}
	if strings.Contains(out, "CL.TE") {
		t.Fatalf("the unapproved call produced a finding: %q", out)
	}
	pending := q.Pending()
	if len(pending) != 1 {
		t.Fatalf("pending approvals = %d, want the one gated probe", len(pending))
	}
	if !strings.Contains(strings.ToLower(pending[0].BlastRadius+pending[0].GuardReason), "127.0.0.1") {
		t.Fatalf("the queued request does not say what it would touch: %+v", pending[0])
	}
	if !aprID.MatchString(out) {
		t.Fatalf("the BLOCKED reply names no durable request id: %q", out)
	}

	// 2. Approved by the operator, relayed as approve:true on the retry.
	args := e2eArgs(target)
	args["approve"] = true
	out, isErr = srv.Call(context.Background(), "tyto_execute", args)
	if isErr {
		t.Fatalf("approved execution failed: %q", out)
	}
	if strings.HasPrefix(out, "BLOCKED") {
		t.Fatalf("approve:true did not clear the gate: %q", out)
	}
	if !strings.Contains(out, "CL.TE desync") {
		t.Fatalf("the approved run proved nothing:\n%s", out)
	}

	// 3. The audit has to carry the whole chain, or none of this is provable
	// after the fact.
	log := sink.String()
	for _, kind := range []string{"approval_requested", "approval_granted", "action"} {
		if !strings.Contains(log, `"kind":"`+kind+`"`) {
			t.Errorf("no %q entry in the audit log:\n%s", kind, log)
		}
	}
}

// TestScanOnlyEngagementCannotReachTheProbe is the other half of the category
// raise: a contract that allows recon and scan only must now be REFUSED, because
// the probe's side effect lands on other users of the target. While this adapter
// declared CategoryScan, such an engagement admitted it.
func TestScanOnlyEngagementCannotReachTheProbe(t *testing.T) {
	target := startPair(t, policy{}, policy{te: strictTE})
	srv, _, q := e2eServer(t, e2eEngagement([]string{"recon", "scan"}, "high"))
	out, isErr := srv.Call(context.Background(), "tyto_execute", e2eArgs(target))
	if !isErr {
		t.Fatalf("a non-intrusive-scan engagement admitted the probe: %q", out)
	}
	if !strings.Contains(strings.ToLower(out), "categor") {
		t.Fatalf("the denial does not say the category was the reason: %q", out)
	}
	if len(q.Pending()) != 0 {
		t.Fatalf("a denied action was queued for approval: %+v", q.Pending())
	}
}

// TestRiskCeilingBelowHighDeniesTheProbe keeps the risk ceiling load-bearing
// too: a medium-risk engagement cannot reach a high-risk probe, approval or not.
func TestRiskCeilingBelowHighDeniesTheProbe(t *testing.T) {
	target := startPair(t, policy{}, policy{te: strictTE})
	srv, _, _ := e2eServer(t, e2eEngagement([]string{"recon", "scan", "exploit"}, "medium"))
	args := e2eArgs(target)
	args["approve"] = true
	out, isErr := srv.Call(context.Background(), "tyto_execute", args)
	if !isErr {
		t.Fatalf("a medium ceiling admitted a high-risk probe: %q", out)
	}
	if New().MaxRisk() != action.RiskHigh {
		t.Fatal("MaxRisk is no longer high, which is what the ceiling test rests on")
	}
}
