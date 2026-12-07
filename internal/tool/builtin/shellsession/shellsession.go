// Package shellsession is the adapter that opens and uses PERSISTENT SHELL
// SESSIONS on a target (internal/remoteshell), through the same guard →
// approval → audit path as every other tool.
//
// ONE EXECUTION PATH, TWO DOORS. Wave 2 landed a chain engine whose stages
// dispatch through the engine/MCP execute path rather than touching adapters
// themselves. A session is therefore reachable from a chain stage, from
// tyto_execute and from the CLI without any of them getting a private route to
// a shell: every command is an Action, every Action is evaluated by the Scope
// Guard, mutating commands are forced through the approval gate, and the audit
// log records what was asked for and what came back.
//
// THE HOST BINDING, which is the part that keeps a session from becoming a
// guard bypass. A session is bound at open time to the host the guard approved.
// Every later command must name that same host as its action target, and this
// adapter refuses the command when it does not — before the session is touched.
// Without that rule, an operator or a planner could open a session against an
// in-scope host and then run commands under an action whose target the guard
// never evaluated, which would make the guard's verdict meaningless for every
// command after the first.
//
// The guard remains upstream and unweakened: this adapter adds a refusal, never
// a permission.
package shellsession

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/remoteshell"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool/builtin/shell"
)

// Tool is the session adapter. It owns the run's session manager, so sessions
// outlive a single action and a chain's later stages find the shell its earlier
// stage opened.
type Tool struct{ mgr *remoteshell.Manager }

// New constructs the adapter with the real transports wired.
func New() *Tool { return &Tool{mgr: remoteshell.NewManager()} }

// NewWith is for tests and for an operator build that wants a restricted
// transport set.
func NewWith(m *remoteshell.Manager) *Tool { return &Tool{mgr: m} }

func (t *Tool) Name() string { return "shellsession" }

// Category is post-exploitation: holding a shell on a client host is not recon
// and it is not a scan. An engagement that has not allowed post_exploit cannot
// run this tool at all, which is the correct default — a client authorizes
// "find the holes" far more often than "live on the box".
func (t *Tool) Category() action.Category { return action.CategoryPostExploit }

// MaxRisk is HIGH, flat. Unlike the kali/shell tools, a read-only command does
// not lower it: the risk is not the command, it is the session. Holding an
// interactive shell on a client's host is intrusive whatever you type into it,
// and the engagement's risk ceiling should be the thing that decides whether
// that is permitted.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskHigh }

// Sessions lists the open sessions, for the console and for `tyto shell list`.
func (t *Tool) Sessions() []remoteshell.Info { return t.mgr.List() }

// CloseAll shuts every session down. The run calls it on the way out: a shell
// left open on a client's host after the operator has gone home is both a
// hygiene failure and, on a real engagement, a finding against yourself.
func (t *Tool) CloseAll() { t.mgr.CloseAll() }

// NeedsApproval forces operator sign-off for the two things that deserve it,
// and implements tool.ApprovalGater.
//
//   - OPENING a session. Establishing interactive access is a decision, not a
//     step, and it is the moment a credential gets used against a client host.
//   - any command that is not provably READ-ONLY, decided by the same
//     deterministic shell.IsReadOnly the console and the guard's risk
//     classifier already use. One source of truth means the read-only call
//     cannot drift between the two places that ask it.
//
// Listing sessions and closing one need no approval: neither touches a target.
func (t *Tool) NeedsApproval(params map[string]string) bool {
	switch op(params) {
	case "open":
		return true
	case "run":
		return !shell.IsReadOnly(strings.TrimSpace(params["command"]))
	default:
		return false
	}
}

func op(params map[string]string) string {
	o := strings.ToLower(strings.TrimSpace(params["op"]))
	if o == "" {
		// Defaulting to "run" would make a typo in `op` run a command; the
		// explicit default is the harmless one.
		if strings.TrimSpace(params["command"]) != "" {
			return "run"
		}
		return ""
	}
	return o
}

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	done := func() (action.Result, error) { res.FinishedAt = time.Now().UTC(); return res, nil }

	switch op(a.Params) {
	case "open":
		return t.open(ctx, a, &res, done)
	case "run":
		return t.run(ctx, a, &res, done)
	case "close":
		name := strings.TrimSpace(a.Params["session"])
		if err := t.mgr.Close(name); err != nil {
			res.Err = err.Error()
			res.Output = "shellsession: " + err.Error()
			return done()
		}
		res.Success = true
		res.Output = "shellsession: closed " + name
		return done()
	case "list":
		res.Success = true
		res.Output = renderList(t.mgr.List())
		return done()
	default:
		res.Err = "no op"
		res.Output = "shellsession: set params.op to open, run, close or list " +
			"(open needs transport+session; run needs session+command)"
		return done()
	}
}

func (t *Tool) open(ctx context.Context, a action.Action, res *action.Result,
	done func() (action.Result, error)) (action.Result, error) {
	spec, err := specFrom(a)
	if err != nil {
		res.Err = err.Error()
		res.Output = "shellsession: " + err.Error()
		return done()
	}
	s, err := t.mgr.Open(ctx, spec)
	if err != nil {
		// A failed open is reported as a failed action, NOT as a session that
		// fails later: a stage that reads "command produced nothing" when there
		// was never a shell draws the wrong conclusion about the target.
		res.Err = err.Error()
		res.Output = "shellsession: could not open " + spec.Name + ": " + err.Error()
		return done()
	}
	info := s.Info()

	// Prove the session with the far end's own answer rather than with the fact
	// that a connection succeeded. `id` costs nothing and is the first thing an
	// operator would type anyway; its output is the evidence this finding
	// carries, so the claim "shell as svc-deploy" has the uid behind it.
	idOut, idErr := s.Run(ctx, "id 2>/dev/null || whoami")
	proof := strings.TrimSpace(idOut.Text)
	if idErr != nil {
		proof = "(identity command failed: " + idErr.Error() + ")"
	}

	res.Success = true
	res.Output = fmt.Sprintf("shellsession %s: %s session on %s%s as %s\nhost key: %s\nstate: %s\n%s",
		info.Name, info.Transport, info.Host, portSuffix(info.Port), displayUser(info.User),
		verifiedWord(info), statefulWord(info), proof)

	res.Findings = append(res.Findings, state.Finding{
		ID:       "SHELLSESSION-" + strings.ToUpper(info.Name) + "-" + a.ID,
		Title:    fmt.Sprintf("Interactive shell session on %s (%s)", info.Host, info.Transport),
		Severity: state.SeverityHigh,
		Target:   a.Target,
		Description: fmt.Sprintf(
			"An interactive command session was established on %s over %s and held open. "+
				"Shell state %s between commands. The far end's own identity output is the evidence. "+
				"Host key verification: %s.",
			info.Host, info.Transport, statefulSentence(info), verifiedWord(info)),
		Evidence:  truncate(proof, 600),
		Tool:      "shellsession",
		Validated: idErr == nil && proof != "",
		FoundAt:   time.Now().UTC(),
	})
	return done()
}

func (t *Tool) run(ctx context.Context, a action.Action, res *action.Result,
	done func() (action.Result, error)) (action.Result, error) {
	name := strings.TrimSpace(a.Params["session"])
	cmd := strings.TrimSpace(a.Params["command"])
	if name == "" || cmd == "" {
		res.Err = "session and command are required"
		res.Output = "shellsession: run needs params.session and params.command"
		return done()
	}
	s, err := t.mgr.Get(name)
	if err != nil {
		res.Err = err.Error()
		res.Output = "shellsession: " + err.Error() + " (open it first with op=open)"
		return done()
	}
	info := s.Info()

	// THE HOST BINDING. The guard evaluated THIS action against THIS target; the
	// session may only be used for the host it was opened against.
	if !sameHost(a.Target, info.Host) {
		res.Err = remoteshell.ErrHostMismatch.Error()
		res.Output = fmt.Sprintf(
			"shellsession: refusing to run — session %q is bound to %s but this action targets %s. "+
				"The guard ruled on %s; running on %s would make that ruling meaningless. "+
				"Open a separate session for %s.",
			name, info.Host, a.Target, a.Target, info.Host, a.Target)
		return done()
	}

	out, err := s.Run(ctx, cmd)
	// Output carries the command back with it: a chain stage reads Result.Output
	// (wave 2's cmdexec defect was exactly this value going missing), and an
	// operator reading an audit record wants the question next to the answer.
	var b strings.Builder
	fmt.Fprintf(&b, "$ %s\n%s", cmd, out.Text)
	if out.Truncated {
		fmt.Fprintf(&b, "\n[output truncated at %d bytes]", len(out.Text))
	}
	fmt.Fprintf(&b, "\n[exit %d, %s]", out.ExitCode, out.Duration.Round(time.Millisecond))
	res.Output = b.String()

	if err != nil {
		res.Err = err.Error()
		// A dead session is removed rather than left to fail every later stage
		// with a different message each time.
		if strings.Contains(err.Error(), remoteshell.ErrDead.Error()) ||
			strings.Contains(err.Error(), remoteshell.ErrClosed.Error()) {
			_ = t.mgr.Close(name)
			res.Output += "\nshellsession: the session died and was dropped; re-open it to continue"
		}
		return done()
	}
	// Success means the SESSION worked. The command's own exit status is
	// reported, never flattened into it: `grep` finding nothing exits 1, and
	// calling that a failed action would make a chain stage skip a branch it
	// should have taken.
	res.Success = true
	return done()
}

// specFrom builds a session spec from the action's params.
func specFrom(a action.Action) (remoteshell.Spec, error) {
	p := a.Params
	name := strings.TrimSpace(p["session"])
	if name == "" {
		return remoteshell.Spec{}, fmt.Errorf("open needs params.session (a name for the session)")
	}
	transport := strings.ToLower(strings.TrimSpace(p["transport"]))
	if transport == "" {
		transport = "ssh"
	}
	host, port := hostPort(a.Target)
	if v := strings.TrimSpace(p["port"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 65535 {
			return remoteshell.Spec{}, fmt.Errorf("port %q is not a port", v)
		}
		port = n
	}
	spec := remoteshell.Spec{
		Name: name, Transport: transport, Host: host, Port: port,
		User:            strings.TrimSpace(p["user"]),
		Password:        p["password"],
		PrivateKeyPEM:   p["private_key"],
		KeyPassphrase:   p["key_passphrase"],
		KnownHostsPath:  strings.TrimSpace(p["known_hosts"]),
		InsecureHostKey: truthy(p["insecure_host_key"]),
		InjectURL:       strings.TrimSpace(p["inject_url"]),
		InjectSeparator: p["inject_separator"],
	}
	if transport == "inject" && spec.InjectURL == "" {
		return remoteshell.Spec{}, fmt.Errorf("the inject transport needs params.inject_url, " +
			"with " + remoteshell.InjectMarker + " marking where the command goes")
	}
	return spec, nil
}

// sameHost compares an action target with a session's bound host. It compares
// hosts, not strings: "http://10.0.0.5:8080/x", "10.0.0.5:22" and "10.0.0.5"
// are the same host, and the comparison must not be fooled either way.
func sameHost(target, bound string) bool {
	th, _ := hostPort(target)
	bh, _ := hostPort(bound)
	if th == "" || bh == "" {
		return false
	}
	if strings.EqualFold(th, bh) {
		return true
	}
	// An IP written two ways (e.g. with a zone or in a different textual form)
	// is still one address.
	tip, bip := net.ParseIP(th), net.ParseIP(bh)
	return tip != nil && bip != nil && tip.Equal(bip)
}

// hostPort pulls a host and port out of a target that may be a bare host, a
// host:port, or a URL.
func hostPort(target string) (string, int) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", 0
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			p, _ := strconv.Atoi(u.Port())
			return u.Hostname(), p
		}
	}
	if h, pStr, err := net.SplitHostPort(t); err == nil {
		p, _ := strconv.Atoi(pStr)
		return h, p
	}
	return t, 0
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func renderList(all []remoteshell.Info) string {
	if len(all) == 0 {
		return "shellsession: no open sessions"
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	var b strings.Builder
	b.WriteString("open shell sessions:\n")
	for _, i := range all {
		fmt.Fprintf(&b, "  %-12s %-6s %s%s  as %-10s  %d cmds  host-key %s  %s\n",
			i.Name, i.Transport, i.Host, portSuffix(i.Port), displayUser(i.User),
			i.Commands, verifiedWord(i), statefulWord(i))
	}
	return b.String()
}

func portSuffix(p int) string {
	if p == 0 {
		return ""
	}
	return ":" + strconv.Itoa(p)
}

func displayUser(u string) string {
	if u == "" {
		return "-"
	}
	return u
}

func verifiedWord(i remoteshell.Info) string {
	if i.HostKeyVerified {
		return "verified"
	}
	if i.Transport == "ssh" {
		return "UNVERIFIED (insecure_host_key)"
	}
	return "n/a"
}

func statefulWord(i remoteshell.Info) string {
	if i.Stateful {
		return "stateful"
	}
	return "cwd-emulated"
}

func statefulSentence(i remoteshell.Info) string {
	if i.Stateful {
		return "persists"
	}
	return "does NOT persist (the working directory is emulated per command; nothing else carries)"
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
