package postfoothold

// The bounded driver. Everything that can run away lives here, and everything
// that bounds it is enforced here and nowhere else.
//
// Run is handed an Exec closure and never builds one: the thing that actually
// talks to the host is the adapter, which sits downstream of guard.Evaluate,
// the approval gate and the audit log. This file therefore cannot be a path
// around the guard — it has no way to reach a target except the one it was
// given.

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// Exec runs one command on the foothold and returns what it printed. The
// adapter supplies it.
type Exec func(ctx context.Context, cmd string) (CmdOutput, error)

// CmdOutput is one command's result, as the session reported it.
type CmdOutput struct {
	Text      string
	ExitCode  int
	Truncated bool
}

// Options configures one playbook run.
type Options struct {
	// Host is the host the session is bound to. It is used to exclude "myself"
	// from the neighbour set and to label findings.
	Host string
	// Target is the action's target, which is what a finding is recorded
	// against so the report and the answer keys agree on where it was seen.
	Target string
	// Session names the held session, for the transcript and the findings.
	Session string
	// Tool is the adapter name recorded on every finding.
	Tool string
	// ActionID makes the finding IDs deterministic per action.
	ActionID string
	// Phases narrows the playbook. Empty means every phase.
	Phases []Phase
	// Budget is the ceiling. Zero fields take the documented defaults.
	Budget Budget
	// ExtraSelfHosts are additional spellings of "this host" to exclude from
	// the neighbour set (an alias, the hostname).
	ExtraSelfHosts []string
	// IsSecretName decides whether an assignment's NAME means its value is a
	// secret. The adapter passes audit.IsSecretName so this package does not
	// become a fourth, drifting copy of that rule.
	IsSecretName func(string) bool
	// Now is injected for deterministic tests.
	Now func() time.Time
}

// ProbeKind says what a recorded command WAS, which matters only for the
// priv-esc playbook (privesc.go): F4's probes are all read-only, F6's are not,
// and a transcript that did not distinguish them would make "detect, do not
// escalate" unauditable. An empty kind means read-only enumeration.
type ProbeKind string

const (
	// KindReadOnly is an enumeration probe: it passes isReadOnlyProbe.
	KindReadOnly ProbeKind = "read-only"
	// KindControl is the negative control — an attempt that SHOULD fail.
	KindControl ProbeKind = "control"
	// KindEscalate is an attempt to USE a candidate priv-esc path.
	KindEscalate ProbeKind = "escalate"
	// KindReadback is the identity re-read that decides whether privilege
	// actually changed. Read-only, but recorded separately because it is the
	// discriminator and an operator has to be able to find it.
	KindReadback ProbeKind = "readback"
)

// ProbeRun is what happened for one probe.
type ProbeRun struct {
	ID       string        `json:"id"`
	Kind     ProbeKind     `json:"kind,omitempty"`
	Phase    Phase         `json:"phase"`
	Command  string        `json:"command"`
	Output   string        `json:"output,omitempty"`
	ExitCode int           `json:"exit_code"`
	Err      string        `json:"error,omitempty"`
	Skipped  string        `json:"skipped,omitempty"`
	Clipped  bool          `json:"clipped,omitempty"`
	Duration time.Duration `json:"duration"`
}

// Ran reports whether the probe actually executed.
func (p ProbeRun) Ran() bool { return p.Skipped == "" }

// Report is everything one bounded playbook run observed.
type Report struct {
	Host     string     `json:"host"`
	Target   string     `json:"target"`
	Session  string     `json:"session"`
	Phases   []Phase    `json:"phases"`
	Budget   Budget     `json:"budget"`
	Probes   []ProbeRun `json:"probes"`
	Identity *Identity  `json:"identity,omitempty"`
	// SudoBinaries are the binaries a NOPASSWD row named. Disclosed policy,
	// not a used one.
	SudoBinaries []string `json:"sudo_binaries,omitempty"`
	// Users are the local accounts /etc/passwd disclosed.
	Users []LocalUser `json:"users,omitempty"`
	// Listeners are the sockets this host listens on.
	Listeners []Endpoint `json:"listeners,omitempty"`
	// Lateral are the OTHER hosts this one named: identified, never contacted.
	Lateral []Neighbour `json:"lateral_targets,omitempty"`
	// DroppedNames are target-supplied filenames the sanitiser refused to put
	// into a command. Reported, because a silent refusal is an invisible one.
	DroppedNames []string `json:"dropped_names,omitempty"`
	// StoppedBy names the budget that ended the run early, or "" when the whole
	// playbook ran.
	StoppedBy string `json:"stopped_by,omitempty"`

	Findings    []state.Finding    `json:"-"`
	Assets      []state.Asset      `json:"-"`
	Credentials []state.Credential `json:"-"`
}

// Run executes the playbook under the budget and returns what it observed.
//
// It never returns a nil report on a non-nil error path that got as far as
// running something: a partial enumeration is exactly what an operator has to
// be able to read, and discarding it would hide the commands that did run.
func Run(ctx context.Context, ex Exec, o Options) (*Report, error) {
	if ex == nil {
		return nil, fmt.Errorf("postfoothold: no exec — this playbook cannot reach a host on its own")
	}
	b, err := o.Budget.Normalize()
	if err != nil {
		return nil, err
	}
	phases := o.Phases
	if len(phases) == 0 {
		phases = Phases()
	}
	now := o.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}

	rep := &Report{Host: o.Host, Target: o.Target, Session: o.Session,
		Phases: phases, Budget: b}

	self := map[string]bool{strings.ToLower(strings.TrimSpace(o.Host)): true}
	for _, h := range o.ExtraSelfHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			self[h] = true
		}
	}
	// Loopback and localhost mean "this very host" — UNLESS the foothold itself
	// sits on a loopback address, which is the proving-ground case: there the
	// box is 127.0.0.1 and 127.0.0.2 is a genuine peer, so loopback must stay
	// eligible as a target and only the foothold's own address is self.
	if !isLoopbackHost(o.Host) {
		for _, h := range []string{"127.0.0.1", "::1", "localhost", "0.0.0.0"} {
			self[h] = true
		}
	}

	// The whole playbook is bounded in wall clock, not just each command.
	runCtx := ctx
	if b.TotalTimeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, b.TotalTimeout)
		defer cancel()
	}

	kept := 0
	// cwd is the one value a derived probe anchors on, and it is only ever set
	// from a value that passed SafeAbsPath.
	cwd := ""
	var credFiles []string

	// run executes one probe under the budget. It returns false when a budget
	// ended the run, so the caller stops rather than continuing to ask.
	run := func(p Probe, id, cmd string) bool {
		if len(rep.Probes) >= b.MaxProbes {
			rep.StoppedBy = fmt.Sprintf("probe budget (%d)", b.MaxProbes)
			return false
		}
		if kept >= b.MaxTotalBytes {
			rep.StoppedBy = fmt.Sprintf("output budget (%d bytes)", b.MaxTotalBytes)
			return false
		}
		if err := runCtx.Err(); err != nil {
			rep.StoppedBy = "playbook deadline (" + b.TotalTimeout.String() + ")"
			return false
		}
		pr := ProbeRun{ID: id, Phase: p.Phase, Command: cmd}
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
		return true
	}

	skip := func(p Probe, id, reason string) {
		rep.Probes = append(rep.Probes, ProbeRun{ID: id, Phase: p.Phase,
			Command: p.Command, Skipped: reason})
	}

	outputOf := func(id string) string {
		for _, pr := range rep.Probes {
			if pr.ID == id {
				return pr.Output
			}
		}
		return ""
	}

probes:
	for _, p := range Playbook(phases...) {
		switch {
		case !p.Derived:
			if !run(p, p.ID, p.Command) {
				break probes
			}
			if p.ID == "cwd" {
				if v := firstLine(outputOf("cwd")); SafeAbsPath(v) {
					cwd = strings.TrimSpace(v)
				}
			}

		case p.ID == "cwd-list":
			if cwd == "" {
				skip(p, p.ID, "the host did not return a usable absolute working "+
					"directory, and a path this playbook made up would be a guess")
				continue
			}
			if !run(p, p.ID, strings.ReplaceAll(p.Command, "${cwd}", cwd)) {
				break probes
			}
			keep, unsafe := ListingEntries(outputOf("cwd-list"), b.MaxCredFiles)
			rep.DroppedNames = append(rep.DroppedNames, unsafe...)
			credFiles = keep

		case p.ID == "cred-file":
			if cwd == "" || len(credFiles) == 0 {
				skip(p, p.ID, "no config-or-credential-named file in the listing; "+
					"the playbook reads files the host said are there, never files it hoped for")
				continue
			}
			for _, name := range credFiles {
				path := JoinPath(cwd, name)
				if !SafeAbsPath(path) {
					rep.DroppedNames = append(rep.DroppedNames, name)
					continue
				}
				if !run(p, p.ID+":"+name, strings.ReplaceAll(p.Command, "${file}", path)) {
					break probes
				}
			}

		default:
			skip(p, p.ID, "unknown derived probe")
		}
	}

	o.observe(rep, self, now())
	return rep, nil
}

// observe turns the probe transcript into typed facts. It is a method on
// Options only so it can see the naming/identity knobs; it touches no network
// and makes no decision about what may run.
func (o Options) observe(rep *Report, self map[string]bool, at time.Time) {
	tool := o.Tool
	if tool == "" {
		tool = "postenum"
	}
	idn := 0
	mint := func(title string, sev state.Severity, desc, ev, impact, repro string) {
		idn++
		rep.Findings = append(rep.Findings, state.Finding{
			ID:          fmt.Sprintf("POSTENUM-%s-%d", strings.ToUpper(nonEmpty(o.ActionID, "RUN")), idn),
			Title:       title,
			Severity:    sev,
			Target:      nonEmpty(o.Target, o.Host),
			Description: desc,
			Evidence:    truncate(ev, 1200),
			Impact:      impact,
			Repro:       repro,
			Tool:        tool,
			// Validated: the claim is "the host printed this", and the probe
			// transcript IS that. The evidence contract downstream
			// (internal/state/proofcontract.go) still has the last word: a
			// finding with nothing bound to it enters as advisory, which is
			// the wanted behaviour and is not routed around here.
			Validated: true,
			FoundAt:   at,
		})
	}

	// ---- identity ---------------------------------------------------------
	if id, ok := ParseIdentity(outputFor(rep, "identity")); ok {
		rep.Identity = &id
		mint(fmt.Sprintf("Foothold on %s runs as %s (uid=%s)", rep.Host, id.User, id.UID),
			state.SeverityHigh,
			fmt.Sprintf("A held command-execution session on %s was asked who it is, and the host "+
				"answered. The identity is the host's own, not an inference from the way the "+
				"foothold was obtained.", rep.Host),
			strings.TrimSpace(outputFor(rep, "identity")),
			"Everything this account can read or run on the host is reachable by whoever holds "+
				"the foothold, including any credential material it can read.",
			"In the held session: `id`")
	}

	// ---- sudo policy ------------------------------------------------------
	if bins := ParseSudoBinaries(outputFor(rep, "sudo-policy")); len(bins) > 0 {
		who := "the foothold account"
		if rep.Identity != nil {
			who = rep.Identity.User
		}
		mint(fmt.Sprintf("Sudo policy on %s lets %s run %s as root without a password",
			rep.Host, who, strings.Join(bins, ", ")),
			state.SeverityHigh,
			"`sudo -n -l` in the held session returned a NOPASSWD entry. This is the policy the "+
				"host DISCLOSED: the playbook did not use it, so this finding reports a "+
				"privilege-escalation path that exists, not a privilege the run holds.",
			strings.TrimSpace(outputFor(rep, "sudo-policy")),
			"Any of the named binaries that can run a shell, write a file or read a file as root "+
				"turns this account into root on the host.",
			"In the held session: `sudo -n -l`")
	}

	// ---- local users ------------------------------------------------------
	if us := ParseLocalUsers(outputFor(rep, "local-users")); len(us) > 0 {
		rep.Users = us
		var inter []string
		for _, u := range us {
			if u.Interactive() {
				inter = append(inter, fmt.Sprintf("%s (uid=%d, %s)", u.Name, u.UID, u.Shell))
			}
		}
		sort.Strings(inter)
		mint(fmt.Sprintf("Local accounts on %s enumerated from the foothold (%s)",
			rep.Host, plural(len(us), "account", "accounts")),
			state.SeverityInfo,
			fmt.Sprintf("/etc/passwd was readable from the held session. %s of the %d accounts have a "+
				"login shell: %s.", plural(len(inter), "account", "accounts"), len(us),
				nonEmpty(strings.Join(inter, "; "), "none")),
			strings.TrimSpace(outputFor(rep, "local-users")),
			"The account list is the target set a recovered password would be tried against "+
				"(credential reuse), and a service account with a login shell is the usual way in.",
			"In the held session: `cat /etc/passwd`")
	}

	// ---- listening services ----------------------------------------------
	if ls := ParseListeners(outputFor(rep, "listeners")); len(ls) > 0 {
		rep.Listeners = ls
		names := make([]string, 0, len(ls))
		for _, e := range ls {
			names = append(names, e.String())
			rep.Assets = append(rep.Assets, state.Asset{
				Type: "service", Value: e.String(), FoundBy: tool,
				Attrs:     map[string]string{"discovered_from": "foothold on " + rep.Host, "probe": "listeners"},
				FirstSeen: at,
			})
		}
		mint(fmt.Sprintf("Services listening on %s, seen from inside (%s)",
			rep.Host, plural(len(ls), "socket", "sockets")),
			state.SeverityInfo,
			"The local socket table was read from the held session. A socket bound to loopback "+
				"here is invisible to an external scan of this host, which is why it is worth "+
				"recording: "+strings.Join(names, ", ")+".",
			strings.TrimSpace(outputFor(rep, "listeners")),
			"A service bound to localhost is reachable by anything holding this foothold, with "+
				"none of the network controls that protect the host's public surface.",
			"In the held session: `ss -ltn`")
	}

	// ---- credential material on disk -------------------------------------
	for _, pr := range rep.Probes {
		if !strings.HasPrefix(pr.ID, "cred-file:") || !pr.Ran() || strings.TrimSpace(pr.Output) == "" {
			continue
		}
		path := strings.TrimPrefix(pr.Command, "cat ")
		as := ParseAssignments(pr.Output, o.IsSecretName)
		if len(as) == 0 {
			continue
		}
		var secretKeys, locators []string
		for _, a := range as {
			if a.Secret {
				secretKeys = append(secretKeys, a.Key)
				rep.Credentials = append(rep.Credentials, state.Credential{
					Kind: state.CredToken, Username: "", Secret: a.Value,
					Source:  tool + " " + path,
					Target:  nonEmpty(o.Target, rep.Host),
					FoundAt: at,
				})
				continue
			}
			if strings.HasPrefix(a.Value, "/") {
				locators = append(locators, a.Key+" -> "+a.Value)
			}
		}
		sort.Strings(secretKeys)
		sort.Strings(locators)
		switch {
		case len(secretKeys) > 0:
			// The KEYS are named; the values are not. The secret itself goes to
			// the credential store, which is the thing built to hold it.
			mint(fmt.Sprintf("Credential material on disk at %s (readable by the foothold)", path),
				state.SeverityMedium,
				fmt.Sprintf("The held session read %s. %s whose name denotes a secret: %s. The "+
					"values are recorded as credentials rather than printed here.",
					path, plural(len(secretKeys), "key", "keys"), strings.Join(secretKeys, ", ")),
				"keys: "+strings.Join(secretKeys, ", "),
				"A secret readable by the foothold account is a secret the holder of this foothold "+
					"has, and is the input to any credential-reuse attempt against the rest of the estate.",
				"In the held session: `cat "+path+"`")
		case len(locators) > 0:
			mint(fmt.Sprintf("Configuration at %s names where this host keeps its secrets", path),
				state.SeverityMedium,
				fmt.Sprintf("The held session read %s. It carries no secret value itself, but it "+
					"names %s on the filesystem: %s. These are LOCATIONS, so this finding claims "+
					"their existence and nothing about their contents — the playbook did not read them.",
					path, plural(len(locators), "path", "paths"), strings.Join(locators, "; ")),
				strings.Join(locators, "\n"),
				"A named secret path tells an attacker with any further privilege exactly what to "+
					"read next, and turns a privilege-escalation path into a credential.",
				"In the held session: `cat "+path+"`")
		}
	}

	// ---- network neighbours (LATERAL TARGETS, identified only) ------------
	seen := map[string]bool{}
	for _, pr := range rep.Probes {
		if !pr.Ran() {
			continue
		}
		for _, n := range ParseNeighbours(pr.ID, pr.Output, self) {
			k := n.Endpoint.String()
			if seen[k] {
				continue
			}
			seen[k] = true
			rep.Lateral = append(rep.Lateral, n)
		}
	}
	sort.Slice(rep.Lateral, func(i, j int) bool {
		return rep.Lateral[i].Endpoint.String() < rep.Lateral[j].Endpoint.String()
	})
	for _, n := range rep.Lateral {
		ep := n.Endpoint
		rep.Assets = append(rep.Assets, state.Asset{
			Type: assetTypeFor(ep), Value: ep.String(), FoundBy: tool,
			Attrs: map[string]string{
				"discovered_from": "foothold on " + rep.Host,
				"probe":           n.Source,
				"reached":         "no",
			},
			FirstSeen: at,
		})
		mint(fmt.Sprintf("Lateral target identified from the foothold on %s: %s", rep.Host, ep.String()),
			state.SeverityMedium,
			fmt.Sprintf("The host named %s in the output of probe %q. It is recorded as an ASSET and "+
				"nothing more: the playbook did not contact it, did not confirm it answers, and "+
				"gained no capability on it. Crossing to it is a separate, separately-authorized "+
				"step.", ep.String(), n.Source),
			n.Context,
			"A host a dmz machine talks to is a host the dmz machine's foothold can usually reach, "+
				"which is the step from one compromised box to the segment behind it.",
			"In the held session, probe "+n.Source+": the line above was in its output")
	}
}

// assetTypeFor keeps the asset vocabulary honest: with a port it is a service,
// without one it is a host.
func assetTypeFor(e Endpoint) string {
	if e.Port == 0 {
		return "host"
	}
	return "service"
}

func outputFor(rep *Report, id string) string {
	for _, pr := range rep.Probes {
		if pr.ID == id {
			return pr.Output
		}
	}
	return ""
}

// isLoopbackHost reports whether a host string is a loopback address or
// "localhost". It is how Run decides whether loopback counts as "self".
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func nonEmpty(v, alt string) string {
	if strings.TrimSpace(v) == "" {
		return alt
	}
	return v
}

// Transcript renders the run as the operator-facing block: the method, the
// commands, what came back, and which budget stopped it. It is also what the
// adapter returns as Result.Output, which is what binds the run's evidence.
func (r *Report) Transcript() string {
	var b strings.Builder
	fmt.Fprintf(&b, "post-foothold enumeration on %s (session %s)\n", r.Host, nonEmpty(r.Session, "-"))
	ph := make([]string, 0, len(r.Phases))
	for _, p := range r.Phases {
		ph = append(ph, string(p))
	}
	fmt.Fprintf(&b, "phases: %s\n", strings.Join(ph, ", "))
	fmt.Fprintf(&b, "budget: %d probe(s) max, %d file read(s) max, %d byte(s) max, %s per probe, %s total\n",
		r.Budget.MaxProbes, r.Budget.MaxCredFiles, r.Budget.MaxTotalBytes,
		r.Budget.ProbeTimeout, r.Budget.TotalTimeout)
	ran := 0
	for _, p := range r.Probes {
		if p.Ran() {
			ran++
		}
	}
	fmt.Fprintf(&b, "probes: %d run, %d skipped\n", ran, len(r.Probes)-ran)
	if r.StoppedBy != "" {
		fmt.Fprintf(&b, "STOPPED EARLY by %s — this enumeration is partial\n", r.StoppedBy)
	}
	for _, p := range r.Probes {
		fmt.Fprintf(&b, "\n[%s/%s] %s\n", p.Phase, p.ID, p.Why())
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
	if len(r.DroppedNames) > 0 {
		fmt.Fprintf(&b, "\nREFUSED to substitute %s the host offered (not a plain filename): %s\n",
			plural(len(r.DroppedNames), "name", "names"), strings.Join(r.DroppedNames, ", "))
	}
	if len(r.Lateral) > 0 {
		b.WriteString("\nlateral targets IDENTIFIED (not contacted, no capability gained):\n")
		for _, n := range r.Lateral {
			fmt.Fprintf(&b, "  %-24s from %s\n", n.Endpoint.String(), n.Source)
		}
	} else {
		b.WriteString("\nlateral targets identified: none\n")
	}
	fmt.Fprintf(&b, "\n%s, %s, %s recorded\n",
		plural(len(r.Findings), "finding", "findings"),
		plural(len(r.Assets), "asset", "assets"),
		plural(len(r.Credentials), "credential", "credentials"))
	return b.String()
}

// Why returns the playbook's reason for a probe, looked up by id so the
// transcript explains itself without the reason being duplicated into the run.
func (p ProbeRun) Why() string {
	base := p.ID
	if i := strings.Index(base, ":"); i >= 0 {
		base = base[:i]
	}
	for _, pb := range playbook {
		if pb.ID == base {
			return pb.Why
		}
	}
	// The priv-esc playbook (privesc.go) shares this transcript type, so its
	// reasons are looked up here too rather than in a second renderer.
	for _, pb := range privescPlaybook {
		if pb.ID == base {
			return pb.Why
		}
	}
	return privEscStepWhy(base)
}
