package postenum

// privesc.go — the adapter for the PRIVILEGE-ESCALATION playbook (item F6).
//
// WHY IT LIVES IN THIS PACKAGE. It shares three things with the F4 adapter next
// to it, and all three are things that must not exist twice: the session
// resolution (a named session an operator already opened, or an explicit spec
// whose open IS the proof of foothold), the HOST BINDING refusal, and the
// hostPort/sameHost rule the binding is decided by. A sibling package would have
// needed its own copy of each, and CLAUDE.md has already paid twice for one rule
// living in three places.
//
// WHAT THE GUARD ALREADY GUARANTEES, and what this adapter adds.
//
//   - CATEGORY post_exploit, RISK HIGH and FLAT — identical to shellsession and
//     postenum. An engagement that has not allowed post-exploit cannot dispatch
//     this tool at all, and the flat risk is deliberate: the risk is driving a
//     shell on a client host, and a detection-only run does not lower it.
//     ZERO DIFF under internal/guard.
//   - APPROVAL, always and unconditionally (tool.ApprovalGater). With no
//     approver wired this fails closed.
//   - POST-FOOTHOLD ONLY. The playbook needs a held session. This adapter never
//     opens one speculatively: it is either handed the name of a session an
//     operator already opened and proved, or it opens one from an explicit spec
//     and proves it with `id` before a single probe runs.
//
// AND THE ONE THING THIS ADAPTER ADDS THAT POSTENUM DOES NOT HAVE: the
// `validate` parameter. Detection is read-only and is the default. USING a
// disclosed path is an action on a client host, so it is opt-in per invocation,
// capped, and every command it can issue is a declared vector reconstructed
// from what the host itself disclosed (postfoothold.IsDeclaredEscalation). The
// payload is an identity readback and nothing else.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/postfoothold"
	"github.com/dukotah/tyto/internal/remoteshell"
)

// PrivEsc is the privilege-escalation playbook adapter. It holds a *Tool only
// to reuse its session resolution and host binding — see the file header.
type PrivEsc struct{ base *Tool }

// NewPrivEsc constructs the adapter with its own session manager.
func NewPrivEsc() *PrivEsc { return &PrivEsc{base: New()} }

// NewPrivEscWith builds the adapter over an existing manager, so the session an
// operator opened with shellsession (and enumerated with postenum) is the very
// session this playbook runs in.
func NewPrivEscWith(m *remoteshell.Manager) *PrivEsc { return &PrivEsc{base: NewWith(m)} }

func (t *PrivEsc) Name() string { return "privesc" }

// Category is post-exploitation: this runs from a foothold and nowhere else.
func (t *PrivEsc) Category() action.Category { return action.CategoryPostExploit }

// MaxRisk is HIGH and flat.
func (t *PrivEsc) MaxRisk() action.RiskLevel { return action.RiskHigh }

// NeedsApproval forces operator sign-off for every invocation and implements
// tool.ApprovalGater. Detection is read-only, but the sweep as a whole — and in
// particular the option to USE a disclosed path — is what a human authorises.
func (t *PrivEsc) NeedsApproval(map[string]string) bool { return true }

func (t *PrivEsc) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	done := func() (action.Result, error) { res.FinishedAt = time.Now().UTC(); return res, nil }
	fail := func(err error) (action.Result, error) {
		res.Err = err.Error()
		res.Output = "privesc: " + err.Error()
		return done()
	}

	checks, err := postfoothold.ParsePrivEscChecks(a.Params["checks"])
	if err != nil {
		return fail(err)
	}
	budget, err := budgetFrom(a.Params)
	if err != nil {
		return fail(err)
	}
	maxVal := 0
	if v := strings.TrimSpace(a.Params["max_validations"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fail(fmt.Errorf("max_validations %q is not a number", v))
		}
		maxVal = n
	}

	sess, ephemeral, err := t.base.session(ctx, a)
	if err != nil {
		return fail(err)
	}
	if ephemeral {
		defer func() { _ = t.base.mgr.Close(sess.Info().Name) }()
	}
	info := sess.Info()

	// THE HOST BINDING, the same rule postenum and shellsession enforce: the
	// guard ruled on a.Target, so the session may only be driven for the host it
	// is bound to.
	if !sameHost(a.Target, info.Host) {
		res.Err = remoteshell.ErrHostMismatch.Error()
		res.Output = fmt.Sprintf(
			"privesc: refusing to run — session %q is bound to %s but this action targets %s. "+
				"The guard ruled on %s; escalating on %s would make that ruling meaningless.",
			info.Name, info.Host, a.Target, a.Target, info.Host)
		return done()
	}

	ex := func(ctx context.Context, cmd string) (postfoothold.CmdOutput, error) {
		out, err := sess.Run(ctx, cmd)
		return postfoothold.CmdOutput{Text: out.Text, ExitCode: out.ExitCode,
			Truncated: out.Truncated}, err
	}

	rep, err := postfoothold.RunPrivEsc(ctx, ex, postfoothold.PrivEscOptions{
		Host:           info.Host,
		Target:         a.Target,
		Session:        info.Name,
		Tool:           t.Name(),
		ActionID:       a.ID,
		Checks:         checks,
		Budget:         budget,
		Validate:       truthy(a.Params["validate"]),
		MaxValidations: maxVal,
	})
	if err != nil {
		res.Err = err.Error()
		res.Output = "privesc: " + err.Error()
		if rep != nil {
			res.Output += "\n\n" + rep.Transcript()
		}
		return done()
	}

	res.Success = true
	res.Output = rep.Transcript()
	res.Findings = rep.Findings
	res.Assets = rep.Assets
	return done()
}
