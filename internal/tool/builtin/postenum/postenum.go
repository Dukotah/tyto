// Package postenum is the adapter for the bounded post-foothold local-recon
// playbook (armada item F4). The playbook itself is internal/postfoothold; this
// file is the thing the Scope Guard, the approval gate and the audit log sit in
// front of, exactly as they sit in front of every other adapter.
//
// WHAT THE GUARD ALREADY GUARANTEES, and what this adapter adds on top.
//
//   - CATEGORY post_exploit, RISK HIGH and FLAT. Identical to shellsession, and
//     for the same reason: an engagement that has not allowed post-exploit
//     cannot dispatch this tool at all. That is the "its own risk gate" the item
//     asks for — enforced by the category allowlist the guard already reads, not
//     by anything new in internal/guard (the diff there is zero).
//   - APPROVAL, always. Running a bounded enumeration sweep on a client host is
//     a decision, not a step, so NeedsApproval returns true unconditionally and
//     the tool implements tool.ApprovalGater. With no approver wired this fails
//     closed, which is the wanted default.
//   - It runs ONLY on a capability that is already proven. The playbook needs a
//     held shell session; this adapter does not open one speculatively. Either
//     it is handed the NAME of a session an operator already opened (and proved,
//     because opening proves it), or it opens one from an explicit spec and the
//     open itself is the proof — a foothold that cannot run `id` is not a
//     foothold and the run aborts before a single enumeration probe.
//
// THE HOST BINDING, reused not reinvented. When the adapter reuses a named
// session it REFUSES to drive it unless the action's target is the host the
// session is bound to — the same invariant shellsession enforces, for the same
// reason: the guard ruled on this action's target, and enumerating a different
// host would make that ruling meaningless.
//
// WHAT IT DOES NOT CLAIM. A neighbour the foothold names is recorded as an
// asset and a "lateral target identified" finding. It is not a crossed
// boundary and grants no capability: the playbook never contacts it. Crossing
// is item F5, and conflating the two is how a chain depth becomes a lie.
package postenum

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/postfoothold"
	"github.com/dukotah/tyto/internal/remoteshell"
)

// Tool is the post-foothold enumeration adapter. It shares the run's session
// manager with shellsession, so a session an operator opened by name can be
// enumerated here without opening a second shell on the same host.
type Tool struct{ mgr *remoteshell.Manager }

// New constructs the adapter with its own session manager. Production wiring
// prefers NewWith so the manager is shared with shellsession.
func New() *Tool { return &Tool{mgr: remoteshell.NewManager()} }

// NewWith builds the adapter over an existing manager (the one shellsession
// holds), so "enumerate the session I opened as edge" reuses that very session.
func NewWith(m *remoteshell.Manager) *Tool { return &Tool{mgr: m} }

func (t *Tool) Name() string { return "postenum" }

// Category is post-exploitation: this is enumeration performed from a foothold,
// which is not recon of an external surface and is reachable only in an
// engagement that allowed post_exploit.
func (t *Tool) Category() action.Category { return action.CategoryPostExploit }

// MaxRisk is HIGH and flat, as shellsession's is: the risk is driving a shell
// on a client host, not the individual read-only probe.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskHigh }

// NeedsApproval forces operator sign-off for every invocation and implements
// tool.ApprovalGater. A bounded local-recon sweep is a decision; the probes are
// read-only but the sweep as a whole is the thing a human authorizes.
func (t *Tool) NeedsApproval(map[string]string) bool { return true }

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	done := func() (action.Result, error) { res.FinishedAt = time.Now().UTC(); return res, nil }

	phases, err := postfoothold.ParsePhases(a.Params["phases"])
	if err != nil {
		res.Err = err.Error()
		res.Output = "postenum: " + err.Error()
		return done()
	}
	budget, err := budgetFrom(a.Params)
	if err != nil {
		res.Err = err.Error()
		res.Output = "postenum: " + err.Error()
		return done()
	}

	sess, ephemeral, err := t.session(ctx, a)
	if err != nil {
		res.Err = err.Error()
		res.Output = "postenum: " + err.Error()
		return done()
	}
	if ephemeral {
		// A session this adapter opened is closed on the way out: a shell left
		// behind on a client host is a hygiene failure and, on a real
		// engagement, a finding against yourself.
		defer func() { _ = t.mgr.Close(sess.Info().Name) }()
	}
	info := sess.Info()

	// THE HOST BINDING. The guard ruled on a.Target; the session may only be
	// driven for the host it is bound to.
	if !sameHost(a.Target, info.Host) {
		res.Err = remoteshell.ErrHostMismatch.Error()
		res.Output = fmt.Sprintf(
			"postenum: refusing to enumerate — session %q is bound to %s but this action targets %s. "+
				"The guard ruled on %s; enumerating %s would make that ruling meaningless.",
			info.Name, info.Host, a.Target, a.Target, info.Host)
		return done()
	}

	ex := func(ctx context.Context, cmd string) (postfoothold.CmdOutput, error) {
		out, err := sess.Run(ctx, cmd)
		return postfoothold.CmdOutput{Text: out.Text, ExitCode: out.ExitCode,
			Truncated: out.Truncated}, err
	}

	rep, err := postfoothold.Run(ctx, ex, postfoothold.Options{
		Host:           info.Host,
		Target:         a.Target,
		Session:        info.Name,
		Tool:           t.Name(),
		ActionID:       a.ID,
		Phases:         phases,
		Budget:         budget,
		ExtraSelfHosts: selfHosts(a.Target, info),
		IsSecretName:   audit.IsSecretName,
	})
	if err != nil {
		res.Err = err.Error()
		res.Output = "postenum: " + err.Error()
		if rep != nil {
			res.Output += "\n\n" + rep.Transcript()
		}
		return done()
	}

	res.Success = true
	res.Output = rep.Transcript()
	res.Findings = rep.Findings
	res.Assets = rep.Assets
	res.Credentials = rep.Credentials
	return done()
}

// session resolves the session to enumerate: a named, already-open one, or a
// fresh one opened from an explicit spec. ephemeral is true for the latter, so
// the caller knows to close it.
func (t *Tool) session(ctx context.Context, a action.Action) (remoteshell.Session, bool, error) {
	name := strings.TrimSpace(a.Params["session"])
	hasSpec := strings.TrimSpace(a.Params["transport"]) != "" ||
		strings.TrimSpace(a.Params["inject_url"]) != ""

	if name != "" && !hasSpec {
		s, err := t.mgr.Get(name)
		if err != nil {
			return nil, false, fmt.Errorf("%v — open it first with the shellsession tool, "+
				"or pass transport/inject_url to open one here", err)
		}
		return s, false, nil
	}

	spec, err := specFrom(a)
	if err != nil {
		return nil, false, err
	}
	s, err := t.mgr.Open(ctx, spec)
	if err != nil {
		return nil, false, fmt.Errorf("could not open a session on %s: %w", spec.Host, err)
	}
	// Prove the foothold before enumerating it: a shell that cannot answer `id`
	// is not a foothold, and running a playbook against it would report an empty
	// enumeration as if the host had nothing rather than as "there was never a
	// shell".
	if out, err := s.Run(ctx, "id 2>/dev/null || whoami"); err != nil || strings.TrimSpace(out.Text) == "" {
		_ = t.mgr.Close(spec.Name)
		if err == nil {
			err = fmt.Errorf("the session opened but proved no command execution (no identity came back)")
		}
		return nil, false, fmt.Errorf("foothold not proven on %s: %w", spec.Host, err)
	}
	return s, true, nil
}

// specFrom builds a session spec from the action's params, mirroring
// shellsession's open path so an operator who knows one knows the other.
func specFrom(a action.Action) (remoteshell.Spec, error) {
	p := a.Params
	name := strings.TrimSpace(p["session"])
	if name == "" {
		name = "postenum-" + a.ID
	}
	transport := strings.ToLower(strings.TrimSpace(p["transport"]))
	if transport == "" {
		if strings.TrimSpace(p["inject_url"]) != "" {
			transport = "inject"
		} else {
			transport = "ssh"
		}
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
		return remoteshell.Spec{}, fmt.Errorf("the inject transport needs params.inject_url, with " +
			remoteshell.InjectMarker + " marking where the command goes")
	}
	return spec, nil
}

// budgetFrom reads the optional budget overrides. A caller that passes nothing
// gets the documented defaults; a negative value is refused by Normalize.
func budgetFrom(p map[string]string) (postfoothold.Budget, error) {
	var b postfoothold.Budget
	ints := []struct {
		key string
		dst *int
	}{
		{"max_probes", &b.MaxProbes},
		{"max_cred_files", &b.MaxCredFiles},
		{"max_output_bytes", &b.MaxOutputBytes},
		{"max_total_bytes", &b.MaxTotalBytes},
	}
	for _, it := range ints {
		if v := strings.TrimSpace(p[it.key]); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return b, fmt.Errorf("%s %q is not a number", it.key, v)
			}
			*it.dst = n
		}
	}
	for _, it := range []struct {
		key string
		dst *time.Duration
	}{
		{"probe_timeout", &b.ProbeTimeout},
		{"total_timeout", &b.TotalTimeout},
	} {
		if v := strings.TrimSpace(p[it.key]); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return b, fmt.Errorf("%s %q is not a duration (e.g. 10s, 1m)", it.key, v)
			}
			*it.dst = d
		}
	}
	return b, nil
}

// selfHosts is the set of spellings that mean "the host I am standing on", so
// the neighbour parse does not report the foothold back to the operator as a
// lateral target. The bound host and the action target are included; loopback
// is handled by the playbook itself, which treats it as self EXCEPT when the
// foothold sits on loopback (the proving-ground case).
func selfHosts(target string, info remoteshell.Info) []string {
	out := []string{info.Host}
	if h, _ := hostPort(target); h != "" {
		out = append(out, h)
	}
	return out
}

// sameHost compares an action target with a session's bound host by HOST, not
// by string: a URL, a host:port and a bare host for the same address all match.
// It mirrors shellsession.sameHost; the two are deliberately the same rule.
func sameHost(target, bound string) bool {
	th, _ := hostPort(target)
	bh, _ := hostPort(bound)
	if th == "" || bh == "" {
		return false
	}
	if strings.EqualFold(th, bh) {
		return true
	}
	tip, bip := net.ParseIP(th), net.ParseIP(bh)
	return tip != nil && bip != nil && tip.Equal(bip)
}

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
