package postfoothold

// privesc_run.go — the bounded driver for the priv-esc playbook (item F6).
//
// Same shape as run.go and for the same reasons: it is handed an Exec closure
// and never builds one, so it cannot be a path around the Scope Guard, the
// approval gate or the audit log; and every bound is enforced here and nowhere
// else, reusing F4's Budget rather than inventing a second one.
//
// The one thing this driver does that F4's does not is ISSUE A COMMAND THAT IS
// NOT READ-ONLY. That happens under four conditions, all enforced below:
//
//	1. Validate was explicitly asked for. Default is detection only.
//	2. The command is a DECLARED vector (IsDeclaredEscalation), built by
//	   reconstruction from a binary the host itself disclosed and sanitised by
//	   SafeAbsPath. Nothing else can be issued, at all.
//	3. The negative control ran first and behaved like a refusal. If it did not,
//	   the run claims nothing — the readback channel cannot discriminate.
//	4. The count is capped (MaxValidations) and every probe still counts against
//	   the Budget's probe, byte and time ceilings.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// PrivEscOptions configures one priv-esc playbook run.
type PrivEscOptions struct {
	// Host is the host the session is bound to, and what findings are labelled with.
	Host string
	// Target is the action's target, which findings are recorded against.
	Target string
	// Session names the held session.
	Session string
	// Tool is the adapter name recorded on every finding.
	Tool string
	// ActionID makes the finding IDs deterministic per action.
	ActionID string
	// Checks narrows the playbook. Empty means every check.
	Checks []PrivEscCheck
	// Budget is the ceiling, reused from F4. Zero fields take its defaults.
	Budget Budget
	// Validate permits the playbook to USE a candidate path to confirm it.
	// False — the default — is detection only: every candidate is reported at
	// INFO and nothing is claimed as validated.
	Validate bool
	// MaxValidations caps how many candidates may be used. Zero takes
	// DefaultMaxValidations; negative is an error, not "unlimited".
	MaxValidations int
	// Now is injected for deterministic tests.
	Now func() time.Time
}

// VectorClass is what a candidate would prove if it worked.
type VectorClass string

const (
	// ClassExec would run a command as root: proving it means proving the uid changed.
	ClassExec VectorClass = "privileged_exec"
	// ClassRootRead would read a file as root: proving it means proving a file
	// unreadable without it came back. It does NOT change the uid.
	ClassRootRead VectorClass = "root_file_read"
	// ClassNone is a candidate this playbook will not attempt at all.
	ClassNone VectorClass = "detect_only"
)

// Candidate is a priv-esc path the host DISCLOSED. It is not a finding of
// escalation and it is never Validated on its own.
type Candidate struct {
	ID    string       `json:"id"`
	Check PrivEscCheck `json:"check"`
	// Vector names the shape ("sudo-nopasswd", "setuid-binary", …).
	Vector string `json:"vector"`
	// Class is what using it would prove, or detect_only.
	Class VectorClass `json:"class"`
	// Binary / Path are the sanitised values the host named.
	Binary string `json:"binary,omitempty"`
	Path   string `json:"path,omitempty"`
	// Evidence is the literal line the host printed.
	Evidence string `json:"evidence"`
	// Why the path matters, operator-facing.
	Why string `json:"why"`
	// Blocked is the reason this candidate will not be attempted, or "".
	Blocked string `json:"blocked,omitempty"`
}

// Verdict is the outcome of trying to confirm a candidate two-sidedly.
type Verdict string

const (
	// VerdictValidated: the two-sided test came out the way the vulnerability
	// predicts. The ONLY verdict that mints a Validated finding.
	VerdictValidated Verdict = "validated"
	// VerdictNotEscalated: the path was used and privilege did NOT change. The
	// disclosed entry is not an escalation. This is the realshell lab's answer,
	// and reporting it as a vulnerability is the exact mistake docs/PRECISION.md
	// was written about.
	VerdictNotEscalated Verdict = "not-escalated"
	// VerdictChannelUnreliable: the control attempt — which should have failed —
	// produced the same signal as success, so nothing can be concluded.
	VerdictChannelUnreliable Verdict = "channel-unreliable"
	// VerdictNoControl: no negative control could be constructed.
	VerdictNoControl Verdict = "no-control"
	// VerdictSkipped: validation was not asked for, or the budget ended it.
	VerdictSkipped Verdict = "skipped"
)

// Validation is one two-sided test and its reasoning, written out so a reviewer
// can see both sides rather than take the verdict on trust.
type Validation struct {
	Candidate string      `json:"candidate"`
	Class     VectorClass `json:"class"`
	Verdict   Verdict     `json:"verdict"`
	// BaselineUID is the uid before anything was attempted.
	BaselineUID string `json:"baseline_uid,omitempty"`
	// ControlUID is the uid read back after the attempt that SHOULD have failed.
	ControlUID string `json:"control_uid,omitempty"`
	// AfterUID is the uid read back after the attempt that should have worked.
	AfterUID string `json:"after_uid,omitempty"`
	// Control / Positive are the two commands, so the pair is reproducible.
	Control  string `json:"control,omitempty"`
	Positive string `json:"positive,omitempty"`
	// Detail is the sentence that explains the verdict.
	Detail string `json:"detail"`
}

// PrivEscReport is everything one bounded priv-esc run observed.
type PrivEscReport struct {
	Host     string         `json:"host"`
	Target   string         `json:"target"`
	Session  string         `json:"session"`
	Checks   []PrivEscCheck `json:"checks"`
	Budget   Budget         `json:"budget"`
	Validate bool           `json:"validate"`
	Probes   []ProbeRun     `json:"probes"`
	Identity *Identity      `json:"identity,omitempty"`
	// Groups are the privileged groups the identity probe named.
	Groups []string `json:"privileged_groups,omitempty"`
	// Candidates are the disclosed paths. Disclosed, not held.
	Candidates []Candidate `json:"candidates,omitempty"`
	// Validations are the two-sided tests that ran.
	Validations []Validation `json:"validations,omitempty"`
	// DroppedValues are target-supplied strings the sanitiser refused to put
	// into a command. Reported, because a silent refusal is an invisible one.
	DroppedValues []string `json:"dropped_values,omitempty"`
	// StoppedBy names the budget that ended the run early.
	StoppedBy string `json:"stopped_by,omitempty"`

	Findings []state.Finding `json:"-"`
	Assets   []state.Asset   `json:"-"`
}

// Escalated reports whether the run confirmed a privilege change two-sidedly.
func (r *PrivEscReport) Escalated() bool {
	for _, v := range r.Validations {
		if v.Verdict == VerdictValidated && v.Class == ClassExec {
			return true
		}
	}
	return false
}

// RunPrivEsc runs the priv-esc playbook under the budget.
func RunPrivEsc(ctx context.Context, ex Exec, o PrivEscOptions) (*PrivEscReport, error) {
	if ex == nil {
		return nil, fmt.Errorf("postfoothold: no exec — this playbook cannot reach a host on its own")
	}
	b, err := o.Budget.Normalize()
	if err != nil {
		return nil, err
	}
	if o.MaxValidations < 0 {
		return nil, fmt.Errorf("postfoothold: a negative validation cap is not an unlimited one")
	}
	maxVal := o.MaxValidations
	if maxVal == 0 {
		maxVal = DefaultMaxValidations
	}
	checks := o.Checks
	if len(checks) == 0 {
		checks = PrivEscChecks()
	}
	now := o.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}

	rep := &PrivEscReport{Host: o.Host, Target: o.Target, Session: o.Session,
		Checks: checks, Budget: b, Validate: o.Validate}

	runCtx := ctx
	if b.TotalTimeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, b.TotalTimeout)
		defer cancel()
	}

	kept := 0
	// exec runs one command under the budget and returns the recorded probe.
	// It returns nil when a budget ended the run, so every caller stops asking.
	exec := func(id string, kind ProbeKind, cmd string) *ProbeRun {
		if len(rep.Probes) >= b.MaxProbes {
			rep.StoppedBy = fmt.Sprintf("probe budget (%d)", b.MaxProbes)
			return nil
		}
		if kept >= b.MaxTotalBytes {
			rep.StoppedBy = fmt.Sprintf("output budget (%d bytes)", b.MaxTotalBytes)
			return nil
		}
		if runCtx.Err() != nil {
			rep.StoppedBy = "playbook deadline (" + b.TotalTimeout.String() + ")"
			return nil
		}
		// THE GATE ON WHAT MAY BE ISSUED. A command is either a read-only
		// enumeration probe or a declared escalation vector. There is no third
		// kind, and this check is here — at the point of execution — rather than
		// only in a test, so a future caller cannot route around it.
		switch kind {
		case KindReadOnly, KindReadback:
			if !isReadOnlyProbe(cmd) {
				rep.Probes = append(rep.Probes, ProbeRun{ID: id, Kind: kind, Command: cmd,
					Skipped: "refused: this playbook's read-only predicate does not recognise " +
						"this command, and it fails closed"})
				return &rep.Probes[len(rep.Probes)-1]
			}
		case KindControl, KindEscalate:
			if !IsDeclaredEscalation(cmd) {
				rep.Probes = append(rep.Probes, ProbeRun{ID: id, Kind: kind, Command: cmd,
					Skipped: "refused: not a declared escalation vector (it is not byte-identical " +
						"to anything this playbook knows how to build)"})
				return &rep.Probes[len(rep.Probes)-1]
			}
		default:
			rep.Probes = append(rep.Probes, ProbeRun{ID: id, Kind: kind, Command: cmd,
				Skipped: "refused: unknown probe kind"})
			return &rep.Probes[len(rep.Probes)-1]
		}
		pr := ProbeRun{ID: id, Kind: kind, Command: cmd}
		cctx, cancel := context.WithTimeout(runCtx, b.ProbeTimeout)
		started := now()
		out, err := ex(cctx, cmd)
		cancel()
		pr.Duration = now().Sub(started)
		pr.ExitCode = out.ExitCode
		text := out.Text
		if len(text) > b.MaxOutputBytes {
			text = text[:b.MaxOutputBytes]
			pr.Clipped = true
		}
		if rem := b.MaxTotalBytes - kept; len(text) > rem {
			text = text[:rem]
			pr.Clipped = true
		}
		kept += len(text)
		pr.Output = text
		if out.Truncated {
			pr.Clipped = true
		}
		if err != nil {
			pr.Err = err.Error()
		}
		rep.Probes = append(rep.Probes, pr)
		return &rep.Probes[len(rep.Probes)-1]
	}

	// ---- 1. DETECTION (read-only, always) ---------------------------------
	for _, p := range PrivEscPlaybook(checks...) {
		if exec(p.ID, KindReadOnly, p.Command) == nil {
			break
		}
	}

	idOut := privEscOutput(rep, "pe-identity")
	if id, ok := ParseIdentity(idOut); ok {
		rep.Identity = &id
		rep.Groups = ParsePrivilegedGroups(idOut)
	}

	// ---- 2. CANDIDATES (disclosed, never held) ----------------------------
	rep.Candidates, rep.DroppedValues = privEscCandidates(rep)

	// ---- 3. VALIDATION (two-sided, opt-in, capped) ------------------------
	o.validate(rep, exec, maxVal)

	o.observePrivEsc(rep, now())
	return rep, nil
}

// privEscCandidates derives the disclosed paths from the detection transcript.
// Every value that will ever be part of a command passes SafeAbsPath here, and
// a value that does not is recorded as dropped rather than silently discarded.
func privEscCandidates(rep *PrivEscReport) (cands []Candidate, dropped []string) {
	add := func(c Candidate) { cands = append(cands, c) }

	// ---- sudo ------------------------------------------------------------
	rows := ParseSudoRows(privEscOutput(rep, "pe-sudo-policy"))
	for i, r := range rows {
		c := Candidate{
			ID: fmt.Sprintf("sudo-%d", i+1), Check: CheckSudo, Vector: "sudo-nopasswd",
			Binary: r.Binary, Path: r.Arg,
			Evidence: "NOPASSWD: " + strings.TrimSpace(r.Binary+" "+r.Arg),
			Why: "the host's own sudo policy says this account may run it as root with no " +
				"password. Whether that is an escalation depends on what the binary can be " +
				"made to do, which is a question only using it can answer",
		}
		switch {
		case strings.EqualFold(r.Binary, "ALL"):
			c.Class, c.Blocked = ClassNone, "the row permits ALL commands, which names no binary to "+
				"use and leaves no binary a negative control could be built from. A control that "+
				"cannot be constructed is not a control (docs/PRECISION.md), so this is reported "+
				"and not attempted"
		case !SafeAbsPath(r.Binary):
			dropped = append(dropped, r.Binary)
			c.Class, c.Blocked = ClassNone, "the policy named it in a form this playbook will not put "+
				"into a command (not a plain absolute path)"
		default:
			if _, ok := BuildExecVector(r.Binary); ok {
				c.Class = ClassExec
			} else if r.Arg != "" {
				if _, ok := BuildReadVector(r.Binary, r.Arg); ok {
					c.Class = ClassRootRead
				}
			}
			if c.Class == "" {
				c.Class, c.Blocked = ClassNone, "this playbook has no declared vector for "+
					baseName(r.Binary)+", and it will not improvise a command against a client host"
			}
		}
		add(c)
	}
	// ---- suid / sgid -----------------------------------------------------
	for _, probe := range []struct{ id, vector, why string }{
		{"pe-suid", "setuid-binary", "a setuid-root binary runs as root for whoever executes it; " +
			"whether THIS one can be made to run something else is a per-binary question"},
		{"pe-sgid", "setgid-binary", "a setgid binary escalates to a group, which is an escalation " +
			"when that group owns something root reads"},
	} {
		for i, p := range ParseSUIDPaths(privEscOutput(rep, probe.id)) {
			add(Candidate{
				ID: fmt.Sprintf("%s-%d", probe.vector, i+1), Check: CheckSUID, Vector: probe.vector,
				Path: p, Evidence: p, Why: probe.why, Class: ClassNone,
				Blocked: "DETECTION ONLY. A setuid binary's escalation is per-binary and does not " +
					"persist in the session's own uid, so there is no readback this playbook could " +
					"use as a discriminator. It is reported as a candidate and nothing more",
			})
		}
	}

	// ---- writable services ----------------------------------------------
	for _, probe := range []string{"pe-units", "pe-initd", "pe-cron"} {
		for i, w := range ParseWorldWritable(privEscOutput(rep, probe)) {
			add(Candidate{
				ID: fmt.Sprintf("%s-%d", probe, i+1), Check: CheckService, Vector: "writable-service",
				Path: w.Name, Evidence: w.Line, Class: ClassNone,
				Why: "the mode the host printed grants write to group or other. A unit or init " +
					"script a non-root account can rewrite is a command root runs at the next start",
				Blocked: "DETECTION ONLY. Confirming it would mean WRITING to a file a service runs " +
					"as root, which is a change to the client's host and is not something an " +
					"enumeration sweep gets to do",
			})
		}
	}

	// ---- token abuse -----------------------------------------------------
	for _, probe := range []struct{ id, why string }{
		{"pe-sockets", "a container runtime socket this account can write to is root on the host: " +
			"the daemon on the other end runs as root and will start a container for anyone who asks"},
		{"pe-caps", "a file capability such as cap_setuid or cap_dac_read_search on an ordinary " +
			"binary is an escalation that a setuid search cannot see"},
	} {
		for i, line := range ParseTokenHandles(privEscOutput(rep, probe.id)) {
			add(Candidate{
				ID: fmt.Sprintf("%s-%d", probe.id, i+1), Check: CheckToken, Vector: "token-handle",
				Evidence: line, Why: probe.why, Class: ClassNone,
				Blocked: "DETECTION ONLY. Confirming it would mean starting a container or using the " +
					"capability, both of which are actions on the client's host well past what an " +
					"enumeration sweep authorises",
			})
		}
	}
	// A privileged group is a handle too, and the identity probe already said so.
	for _, g := range rep.Groups {
		add(Candidate{
			ID: "group-" + g, Check: CheckToken, Vector: "privileged-group",
			Evidence: "groups=…(" + g + ")", Class: ClassNone,
			Why: "membership of " + g + " is effectively root on an ordinary Linux host, by " +
				"policy rather than by bug",
			Blocked: "DETECTION ONLY. The group is reported from the host's own `id` output; using " +
				"it is a separate decision",
		})
	}
	sort.Strings(dropped)
	return cands, dropped
}

// validate runs the two-sided tests. The structure of this function IS the
// precision argument, so it is worth reading in order:
//
//	a. no baseline identity => nothing is attempted. Without a uid before, a uid
//	   after proves nothing.
//	b. baseline is already root => nothing to escalate, and claiming an
//	   escalation from root to root would be a lie about a boundary.
//	c. for an exec candidate: build the control FIRST. Run it, read identity
//	   back. If the readback says root, the channel cannot discriminate and the
//	   whole validation phase stops — including for the other candidates, since
//	   they share the channel.
//	d. only then run the positive, and read identity back with a SEPARATE
//	   command. Validated requires baseline != 0 AND control == baseline AND
//	   after == 0.
//	e. for a read candidate: the control is reading the file WITHOUT sudo, which
//	   must not return the content. The discriminator is a line present in the
//	   privileged read that is absent from the control AND that does not quote
//	   the path we sent — a parser or sudo that rejects the construct and echoes
//	   it back (N3) therefore cannot pass.
func (o PrivEscOptions) validate(rep *PrivEscReport, exec func(string, ProbeKind, string) *ProbeRun, maxVal int) {
	note := func(c Candidate, v Verdict, detail string) {
		rep.Validations = append(rep.Validations, Validation{
			Candidate: c.ID, Class: c.Class, Verdict: v, Detail: detail,
			BaselineUID: baselineUID(rep)})
	}
	if !o.Validate {
		for _, c := range rep.Candidates {
			if c.Class != ClassNone {
				note(c, VerdictSkipped, "the run was detection-only: using a disclosed path is a "+
					"separate decision and was not asked for, so this candidate is reported and not confirmed")
			}
		}
		return
	}
	base := baselineUID(rep)
	if base == "" {
		for _, c := range rep.Candidates {
			if c.Class != ClassNone {
				note(c, VerdictSkipped, "the host returned no parsable uid, so there is no baseline. "+
					"A uid read AFTER an attempt proves nothing without the uid before it")
			}
		}
		return
	}
	if base == "0" {
		for _, c := range rep.Candidates {
			if c.Class != ClassNone {
				note(c, VerdictSkipped, "the foothold is already uid=0: there is no privilege boundary "+
					"left to cross here, and reporting one would be a claim about a boundary that was "+
					"never there")
			}
		}
		return
	}

	policy := make([]string, 0, len(rep.Candidates))
	for _, c := range rep.Candidates {
		if c.Check == CheckSudo && c.Binary != "" {
			policy = append(policy, c.Binary)
		}
	}

	used := 0
	channelDead := false
	for _, c := range rep.Candidates {
		if c.Class == ClassNone {
			continue
		}
		if channelDead {
			note(c, VerdictChannelUnreliable, "an earlier control attempt on this session produced the "+
				"same signal as a success, so this session's readback cannot discriminate for any candidate")
			continue
		}
		if used >= maxVal {
			note(c, VerdictSkipped, fmt.Sprintf("validation cap reached (%d): using a disclosed path is "+
				"an action on the client's host, so the number of them is bounded", maxVal))
			continue
		}
		switch c.Class {
		case ClassExec:
			v, dead := o.validateExec(rep, exec, c, base, policy)
			rep.Validations = append(rep.Validations, v)
			channelDead = channelDead || dead
		case ClassRootRead:
			rep.Validations = append(rep.Validations, o.validateRootRead(rep, exec, c, base))
		}
		used++
	}
}

// validateExec is the two-sided test for "can this path run a command as root".
// The discriminator is the uid a SEPARATE later command reports: a refusal, a
// quoted error, a 200-shaped success message and a silent gate all leave it
// unchanged, and none of them can move it.
func (o PrivEscOptions) validateExec(rep *PrivEscReport, exec func(string, ProbeKind, string) *ProbeRun,
	c Candidate, base string, policy []string) (Validation, bool) {
	v := Validation{Candidate: c.ID, Class: c.Class, BaselineUID: base}

	ctrl, ok := BuildControlVector(policy)
	if !ok {
		v.Verdict = VerdictNoControl
		v.Detail = "no negative control could be built: the disclosed policy covers every binary " +
			"this playbook would have used as the attempt-that-should-fail. A control that cannot be " +
			"constructed is not a control (docs/PRECISION.md), so nothing is claimed here"
		return v, false
	}
	v.Control = ctrl
	if exec(c.ID+":control", KindControl, ctrl) == nil {
		v.Verdict = VerdictSkipped
		v.Detail = "the budget ended the run before the control could be issued, and the positive " +
			"half is never run without it"
		return v, false
	}
	back := exec(c.ID+":control-readback", KindReadback, "id")
	if back == nil {
		v.Verdict = VerdictSkipped
		v.Detail = "the budget ended the run before the control's identity readback"
		return v, false
	}
	if id, ok := ParseIdentity(back.Output); ok {
		v.ControlUID = id.UID
	}
	if v.ControlUID == "" {
		v.Verdict = VerdictChannelUnreliable
		v.Detail = "the identity readback after the control returned nothing this playbook can parse " +
			"as a uid. With no readable control side there is no two-sided test, so nothing is claimed"
		return v, true
	}
	if v.ControlUID != base {
		v.Verdict = VerdictChannelUnreliable
		v.Detail = fmt.Sprintf("the control attempt — a sudo invocation the disclosed policy does NOT "+
			"permit — moved the uid from %s to %s. A session whose identity changes on an attempt "+
			"that should have been refused cannot tell an escalation from a refusal, so nothing is "+
			"claimed on it", base, v.ControlUID)
		return v, true
	}

	pos, ok := BuildExecVector(c.Binary)
	if !ok {
		v.Verdict = VerdictSkipped
		v.Detail = "no declared vector for this binary"
		return v, false
	}
	v.Positive = pos
	if exec(c.ID+":escalate", KindEscalate, pos) == nil {
		v.Verdict = VerdictSkipped
		v.Detail = "the budget ended the run before the positive half could be issued"
		return v, false
	}
	after := exec(c.ID+":readback", KindReadback, "id")
	if after == nil {
		v.Verdict = VerdictSkipped
		v.Detail = "the budget ended the run before the identity readback, and the escalation " +
			"command's own output is deliberately NOT accepted as proof"
		return v, false
	}
	if id, ok := ParseIdentity(after.Output); ok {
		v.AfterUID = id.UID
	}
	switch {
	case v.AfterUID == "0":
		v.Verdict = VerdictValidated
		v.Detail = fmt.Sprintf("two-sided: a separate `id` reported uid=%s before and uid=0 after the "+
			"disclosed path was used, while the control attempt (%s) left it at uid=%s. The "+
			"discriminator is the privilege the session HOLDS, read back by its own command — not the "+
			"escalation command's output, which a refusal could have quoted", base, ctrl, v.ControlUID)
	case v.AfterUID == "":
		v.Verdict = VerdictNotEscalated
		v.Detail = "the identity readback after the attempt returned nothing parsable as a uid, so " +
			"the attempt is not confirmed. Reported as a candidate, not as an escalation"
	default:
		v.Verdict = VerdictNotEscalated
		v.Detail = fmt.Sprintf("the disclosed path was used and the uid did NOT change (%s before, %s "+
			"after). The policy entry exists and is not, on its own, a privilege-escalation path on "+
			"this host — which is the distinction between a disclosed misconfiguration and an "+
			"exploitable one", base, v.AfterUID)
	}
	return v, false
}

// validateRootRead is the two-sided test for "can this path read a file as
// root". It claims a FILE READ and explicitly not a uid change, because reading
// a file as root is not holding root.
func (o PrivEscOptions) validateRootRead(rep *PrivEscReport, exec func(string, ProbeKind, string) *ProbeRun,
	c Candidate, base string) Validation {
	v := Validation{Candidate: c.ID, Class: c.Class, BaselineUID: base}
	if !SafeAbsPath(c.Path) {
		v.Verdict = VerdictSkipped
		v.Detail = "the path the policy named is not a plain absolute path and will not be put into a command"
		return v
	}
	// The control is the UNPRIVILEGED read: read-only, and it must not succeed.
	v.Control = "cat " + c.Path
	ctl := exec(c.ID+":control", KindReadOnly, v.Control)
	if ctl == nil {
		v.Verdict = VerdictSkipped
		v.Detail = "the budget ended the run before the control read"
		return v
	}
	pos, ok := BuildReadVector(c.Binary, c.Path)
	if !ok {
		v.Verdict = VerdictSkipped
		v.Detail = "no declared read vector for this binary"
		return v
	}
	v.Positive = pos
	pr := exec(c.ID+":read", KindEscalate, pos)
	if pr == nil {
		v.Verdict = VerdictSkipped
		v.Detail = "the budget ended the run before the privileged read"
		return v
	}

	ctlLines := map[string]bool{}
	for _, l := range strings.Split(ctl.Output, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			ctlLines[t] = true
		}
	}
	// THE DISCRIMINATOR: a line the privileged read returned that the
	// unprivileged read did not, and that does not quote the path we sent. A
	// hardened sudo that refuses and echoes the construct it refused (N3) names
	// the path, so it cannot produce one of these; nor can a silent refusal (N4,
	// no lines at all) or a refusal delivered as a success (N1, whose text is
	// the same either way only if it ALSO appears unprivileged — and if it does
	// not, it still has to not mention the path).
	var newLines []string
	for _, l := range strings.Split(pr.Output, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || ctlLines[t] || strings.Contains(t, c.Path) {
			continue
		}
		newLines = append(newLines, t)
	}
	switch {
	case hasContent(ctl.Output) && !LooksLikeRefusal(ctl.Output):
		v.Verdict = VerdictNotEscalated
		v.Detail = fmt.Sprintf("the file at %s was readable WITHOUT the sudo entry, so the entry is "+
			"not what grants the read. Nothing about privilege is claimed", c.Path)
	case len(newLines) == 0:
		v.Verdict = VerdictNotEscalated
		v.Detail = fmt.Sprintf("the privileged read returned nothing the unprivileged read did not "+
			"already return, once any line quoting %s is discounted. A refusal that echoes the "+
			"construct it refused looks exactly like this, so nothing is claimed", c.Path)
	case LooksLikeRefusal(pr.Output) && len(newLines) == 1:
		v.Verdict = VerdictNotEscalated
		v.Detail = "the privileged read's only new line reads as a refusal, so the entry is reported " +
			"as a candidate rather than as a confirmed root read"
	default:
		v.Verdict = VerdictValidated
		v.Detail = fmt.Sprintf("two-sided: `cat %s` returned no content to this account, and the "+
			"disclosed `sudo %s %s` entry returned %s the unprivileged read could not get. The "+
			"capability proven is a FILE READ as root; the uid did not change and is not claimed to "+
			"have", c.Path, c.Binary, c.Path, plural(len(newLines), "line", "lines"))
	}
	return v
}

func hasContent(s string) bool { return strings.TrimSpace(s) != "" }

func baselineUID(rep *PrivEscReport) string {
	if rep.Identity == nil {
		return ""
	}
	return rep.Identity.UID
}

func privEscOutput(rep *PrivEscReport, id string) string {
	for _, pr := range rep.Probes {
		if pr.ID == id {
			return pr.Output
		}
	}
	return ""
}

// privEscStepWhy explains the validation steps in the transcript. Their ids are
// built from a candidate id plus a suffix, so the lookup is on the suffix.
func privEscStepWhy(id string) string {
	switch {
	case strings.HasSuffix(id, ":control"):
		return "THE NEGATIVE HALF: an attempt that SHOULD fail. If this one succeeds, the channel " +
			"cannot tell a refusal from an escalation and nothing is claimed"
	case strings.HasSuffix(id, ":control-readback"):
		return "the identity after the control. It must be unchanged"
	case strings.HasSuffix(id, ":escalate"), strings.HasSuffix(id, ":read"):
		return "THE POSITIVE HALF: the disclosed path, used once, with an identity readback as its " +
			"only payload"
	case strings.HasSuffix(id, ":readback"):
		return "THE DISCRIMINATOR: a separate command asking the host who it is now. This, and not " +
			"the escalation command's own output, is what decides the verdict"
	}
	return ""
}

// ---- findings -------------------------------------------------------------

// observePrivEsc turns the run into typed facts. The rule it obeys:
//
//	ONLY a two-sided VerdictValidated mints Validated=true. Everything else —
//	a disclosed candidate, a path that was used and changed nothing, a channel
//	that could not discriminate — is INFO and Validated=false, so no downstream
//	scorer, report or ledger can read it as a crossed boundary.
func (o PrivEscOptions) observePrivEsc(rep *PrivEscReport, at time.Time) {
	tool := o.Tool
	if tool == "" {
		tool = "privesc"
	}
	idn := 0
	mint := func(title string, sev state.Severity, validated bool, desc, ev, impact, repro string) {
		idn++
		rep.Findings = append(rep.Findings, state.Finding{
			ID:          fmt.Sprintf("PRIVESC-%s-%d", strings.ToUpper(nonEmpty(o.ActionID, "RUN")), idn),
			Title:       title,
			Severity:    sev,
			Target:      nonEmpty(o.Target, o.Host),
			Description: desc,
			Evidence:    truncate(ev, 1200),
			Impact:      impact,
			Repro:       repro,
			Tool:        tool,
			Validated:   validated,
			FoundAt:     at,
		})
	}

	who := "the foothold account"
	if rep.Identity != nil {
		who = fmt.Sprintf("%s (uid=%s)", rep.Identity.User, rep.Identity.UID)
	}

	byID := map[string]Candidate{}
	for _, c := range rep.Candidates {
		byID[c.ID] = c
	}

	// ---- the validated claims --------------------------------------------
	for _, v := range rep.Validations {
		c := byID[v.Candidate]
		switch v.Verdict {
		case VerdictValidated:
			if v.Class == ClassExec {
				mint(fmt.Sprintf("Privilege escalation CONFIRMED on %s: %s to uid=0(root) via the sudo "+
					"NOPASSWD entry for %s", rep.Host, who, c.Binary),
					state.SeverityCritical, true,
					"The host's own sudo policy disclosed a NOPASSWD entry, and the playbook then "+
						"CONFIRMED it two-sidedly rather than reporting the policy as the vulnerability. "+
						v.Detail,
					fmt.Sprintf("baseline:  id -> uid=%s\ncontrol:   %s   -> id -> uid=%s\npositive:  %s\nreadback:  id -> uid=%s",
						v.BaselineUID, v.Control, v.ControlUID, v.Positive, v.AfterUID),
					"Whoever holds this foothold holds root on the host: every file, every credential "+
						"and every service on it, and any trust the host is given by the rest of the estate.",
					fmt.Sprintf("In the held session: `id`, then `%s`, then `%s`, then `id` again. The "+
						"middle command is the control and must leave the uid unchanged.", v.Control, v.Positive))
				rep.Assets = append(rep.Assets, state.Asset{
					Type: "credential-context", Value: "root@" + rep.Host, FoundBy: tool,
					Attrs: map[string]string{"proven_by": "uid readback on a separate command",
						"vector": "sudo-nopasswd " + c.Binary}, FirstSeen: at,
				})
				continue
			}
			mint(fmt.Sprintf("Root-only file %s read from the foothold on %s via the sudo NOPASSWD entry for %s",
				c.Path, rep.Host, c.Binary),
				state.SeverityHigh, true,
				"The disclosed sudo entry was confirmed two-sidedly as a FILE READ as root. It is NOT "+
					"a privilege change: the session's uid was not altered and this finding does not "+
					"claim it was. "+v.Detail,
				fmt.Sprintf("control:   %s   (no content to this account)\npositive:  %s   (content returned)",
					v.Control, v.Positive),
				"Any file on the host is readable by whoever holds this foothold, which in practice "+
					"means every secret the host keeps on disk — without the session ever becoming root.",
				fmt.Sprintf("In the held session: `%s` (must fail), then `%s`", v.Control, v.Positive))

		case VerdictNotEscalated:
			mint(fmt.Sprintf("Priv-esc candidate on %s NOT confirmed: the disclosed entry for %s did not "+
				"escalate", rep.Host, nonEmpty(c.Binary, c.Path)),
				state.SeverityInfo, false,
				"This is recorded so the negative is visible rather than absent. The host disclosed a "+
					"path, the playbook used it once, and the two-sided test came out NEGATIVE. "+v.Detail,
				fmt.Sprintf("disclosed: %s\ncontrol:   %s\npositive:  %s\nuid before %s, uid after %s",
					c.Evidence, v.Control, v.Positive, v.BaselineUID, nonEmpty(v.AfterUID, "unparsable")),
				"None proven. The entry may still matter for defence in depth, but it is not an "+
					"escalation path on this host and must not be reported as one.",
				fmt.Sprintf("In the held session: `id`, `%s`, `id`", v.Positive))

		case VerdictChannelUnreliable, VerdictNoControl:
			mint(fmt.Sprintf("Priv-esc check on %s declined to conclude (%s)", rep.Host, v.Verdict),
				state.SeverityInfo, false,
				"The playbook refused to claim anything here, and the reason is the finding: "+v.Detail,
				fmt.Sprintf("candidate: %s\ncontrol:   %s\nuid baseline %s, uid after control %s",
					c.Evidence, nonEmpty(v.Control, "(none could be built)"), v.BaselineUID,
					nonEmpty(v.ControlUID, "unparsable")),
				"Unknown, and stated as unknown. An unverifiable claim does not get to ship as a "+
					"measured one (docs/PRECISION.md).",
				"Re-run with a session whose identity readback is trustworthy, or confirm by hand.")
		}
	}

	// ---- the candidates, as candidates -----------------------------------
	validatedCand := map[string]bool{}
	notedCand := map[string]bool{}
	for _, v := range rep.Validations {
		notedCand[v.Candidate] = true
		if v.Verdict == VerdictValidated {
			validatedCand[v.Candidate] = true
		}
	}
	byCheck := map[PrivEscCheck][]Candidate{}
	for _, c := range rep.Candidates {
		if validatedCand[c.ID] {
			continue // already reported, with proof
		}
		byCheck[c.Check] = append(byCheck[c.Check], c)
	}
	for _, chk := range PrivEscChecks() {
		cs := byCheck[chk]
		if len(cs) == 0 {
			continue
		}
		var lines []string
		for _, c := range cs {
			reason := c.Blocked
			if reason == "" {
				for _, v := range rep.Validations {
					if v.Candidate == c.ID {
						reason = string(v.Verdict) + ": " + v.Detail
						break
					}
				}
			}
			lines = append(lines, fmt.Sprintf("%s [%s] %s — %s", c.ID, c.Vector, c.Evidence, reason))
		}
		mint(fmt.Sprintf("Privilege-escalation %s on %s: %s disclosed, NOT confirmed",
			chk, rep.Host, plural(len(cs), "candidate", "candidates")),
			state.SeverityInfo, false,
			fmt.Sprintf("The %s check found %s that the host itself disclosed to %s. Every one of them "+
				"is reported as a CANDIDATE: a path that MAY exist. None of them is evidence that "+
				"privilege can be escalated, and this finding deliberately carries validated=false so "+
				"nothing downstream can read it as a crossed boundary.",
				chk, plural(len(cs), "path", "paths"), who),
			strings.Join(lines, "\n"),
			"If one of these is real, it turns this foothold into root. Which of them is real is a "+
				"question that needs the path to be used, under its own authorization.",
			"In the held session, the "+string(chk)+" probes of this playbook (see the transcript).")
	}

	if len(rep.Candidates) == 0 {
		mint(fmt.Sprintf("No privilege-escalation candidate disclosed on %s", rep.Host),
			state.SeverityInfo, false,
			fmt.Sprintf("The %s checks ran against the foothold held as %s and the host disclosed "+
				"nothing this playbook recognises as a candidate path. That is a statement about "+
				"these checks, not a clean bill of health.", plural(len(rep.Checks), "check", "checks"), who),
			rep.Transcript(), "None observed.",
			"In the held session: the probes listed in the transcript.")
	}
}

// Transcript renders the run as the operator-facing block: the method, both
// sides of every test, and which budget stopped it. It is what the adapter
// returns as Result.Output, which is what binds the run's evidence — and it is
// deliberately explicit about which commands were NOT read-only.
func (r *PrivEscReport) Transcript() string {
	var b strings.Builder
	fmt.Fprintf(&b, "post-foothold PRIVILEGE-ESCALATION playbook on %s (session %s)\n",
		r.Host, nonEmpty(r.Session, "-"))
	ck := make([]string, 0, len(r.Checks))
	for _, c := range r.Checks {
		ck = append(ck, string(c))
	}
	fmt.Fprintf(&b, "checks: %s\n", strings.Join(ck, ", "))
	mode := "DETECTION ONLY (no disclosed path was used)"
	if r.Validate {
		mode = "DETECT + CONFIRM (a disclosed path may be used once, two-sidedly, payload `" +
			execPayload + "`)"
	}
	fmt.Fprintf(&b, "mode: %s\n", mode)
	fmt.Fprintf(&b, "budget: %d probe(s) max, %d byte(s) max, %s per probe, %s total\n",
		r.Budget.MaxProbes, r.Budget.MaxTotalBytes, r.Budget.ProbeTimeout, r.Budget.TotalTimeout)
	ran := 0
	for _, p := range r.Probes {
		if p.Ran() {
			ran++
		}
	}
	fmt.Fprintf(&b, "probes: %d run, %d skipped\n", ran, len(r.Probes)-ran)
	if r.Identity != nil {
		fmt.Fprintf(&b, "baseline identity: uid=%s(%s)\n", r.Identity.UID, r.Identity.User)
	}
	if r.StoppedBy != "" {
		fmt.Fprintf(&b, "STOPPED EARLY by %s — this run is partial\n", r.StoppedBy)
	}
	for _, p := range r.Probes {
		kind := string(p.Kind)
		if kind == "" {
			kind = string(KindReadOnly)
		}
		fmt.Fprintf(&b, "\n[%s/%s] %s\n", kind, p.ID, p.Why())
		if !p.Ran() {
			fmt.Fprintf(&b, "  SKIPPED: %s\n", p.Skipped)
			continue
		}
		fmt.Fprintf(&b, "$ %s\n", p.Command)
		out := strings.TrimRight(p.Output, "\n")
		if out == "" {
			out = "(no output)"
		}
		for _, line := range strings.Split(out, "\n") {
			fmt.Fprintf(&b, "  %s\n", line)
		}
		if p.Clipped {
			b.WriteString("  [output clipped by the byte budget]\n")
		}
		if p.Err != "" {
			fmt.Fprintf(&b, "  error: %s\n", p.Err)
		}
	}
	if len(r.DroppedValues) > 0 {
		fmt.Fprintf(&b, "\nREFUSED to substitute %s the host offered: %s\n",
			plural(len(r.DroppedValues), "value", "values"), strings.Join(r.DroppedValues, ", "))
	}
	b.WriteString("\ncandidates DISCLOSED (a path that may exist, not a privilege held):\n")
	if len(r.Candidates) == 0 {
		b.WriteString("  none\n")
	}
	for _, c := range r.Candidates {
		fmt.Fprintf(&b, "  %-22s %-18s %s\n", c.ID, c.Vector, c.Evidence)
		if c.Blocked != "" {
			fmt.Fprintf(&b, "      not attempted: %s\n", c.Blocked)
		}
	}
	b.WriteString("\ntwo-sided confirmation:\n")
	if len(r.Validations) == 0 {
		b.WriteString("  none attempted\n")
	}
	for _, v := range r.Validations {
		fmt.Fprintf(&b, "  %-22s %-18s %s\n", v.Candidate, v.Verdict, v.Detail)
		if v.Verdict == VerdictValidated && v.Class == ClassExec {
			fmt.Fprintf(&b, "      PRIVILEGE CHANGE OBSERVED: uid=%s -> uid=%s, control left it at uid=%s\n",
				v.BaselineUID, v.AfterUID, v.ControlUID)
		}
		if v.Verdict == VerdictValidated && v.Class == ClassRootRead {
			fmt.Fprintf(&b, "      ROOT FILE READ OBSERVED: %s returned content the unprivileged read could not\n",
				v.Positive)
		}
	}
	if !r.Escalated() {
		b.WriteString("\nNO PRIVILEGE CHANGE WAS OBSERVED on this host by this run.\n")
	}
	fmt.Fprintf(&b, "\n%s, %s recorded\n",
		plural(len(r.Findings), "finding", "findings"),
		plural(len(r.Assets), "asset", "assets"))
	return b.String()
}
