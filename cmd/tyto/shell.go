package main

// `tyto shell` — the operator's door to a persistent shell session on a target.
//
// WHY THIS IS A REPL AND NOT `shell open` / `shell run`. A session is live
// process state: one connection, one shell, held open. Two separate CLI
// invocations are two processes, so `shell open` followed by `shell run` could
// not share a shell — the second would have to re-authenticate, and the working
// directory and environment the first one established would be gone. That is
// precisely the one-shot behaviour internal/remoteshell exists to end. So the
// session's life is this command's life: it opens, you work in it, and it closes
// when you leave.
//
// Every command typed here is dispatched through internal/mcpsrv — the same
// path `tyto_execute` takes. The Scope Guard rules on each one against the
// session's bound host, anything that is not provably read-only is gated for
// approval (and you are asked, inline, with the command in front of you), and
// every decision and result lands in the hash-chained audit log. There is no
// faster private route to the shell, deliberately: the value of the audit log
// is that it is complete.

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/mcpsrv"
	"github.com/dukotah/tyto/internal/remoteshell"
	"github.com/dukotah/tyto/internal/tool/adapter"
	"github.com/dukotah/tyto/internal/tool/builtin/shell"
)

type shellOptions struct {
	engPath   string
	target    string
	name      string
	transport string
	user      string
	password  string
	keyPath   string
	knownHost string
	insecure  bool
	port      int
	injectURL string
	injectSep string
	auditPath string
	queuePath string
	exec      string
	yes       bool
	command   string
}

func newShellCmd() *cobra.Command {
	o := &shellOptions{}
	cmd := &cobra.Command{
		Use:   "shell",
		Short: "Hold an interactive shell session on an in-scope host",
		Long: "Open a persistent shell on a target and work in it. Unlike one-shot command\n" +
			"execution, the session keeps its working directory and environment between\n" +
			"commands, which is what post-exploitation enumeration actually needs.\n\n" +
			"The engagement must ALLOW the post_exploit category and a HIGH risk ceiling:\n" +
			"holding a shell on a client's host is intrusive whatever you type into it, and\n" +
			"a client authorizes \"find the holes\" far more often than \"live on the box\".\n\n" +
			"Three transports:\n" +
			"  ssh     a real shell over SSH. The host key is verified against known_hosts\n" +
			"          and the dial FAILS CLOSED if it cannot be; --insecure-host-key\n" +
			"          accepts an unverified key deliberately and is recorded as such.\n" +
			"  inject  an HTTP command-injection point (--inject-url with " + remoteshell.InjectMarker + " marking\n" +
			"          where the command goes). Every command is a separate request, so the\n" +
			"          working directory is EMULATED and nothing else persists.\n" +
			"  local   a real shell on tyto's own host, for the operator's own toolbox.\n\n" +
			"Inside the session: type a command and press enter. `:info` describes the\n" +
			"session, `:exit` closes it. Anything not provably read-only is gated and you\n" +
			"are asked before it runs (--yes pre-authorizes, for a scripted run).",
		Args: cobra.NoArgs,
		RunE: o.run,
	}
	f := cmd.Flags()
	f.StringVar(&o.engPath, "engagement", "", "path to engagement YAML (required)")
	f.StringVar(&o.target, "target", "", "the host to open the session on — must be in scope (required)")
	f.StringVar(&o.name, "session", "s1", "a name for the session (appears in the audit log and the report)")
	f.StringVar(&o.transport, "transport", "ssh", "ssh | inject | local")
	f.StringVar(&o.user, "user", "", "ssh user")
	f.StringVar(&o.password, "password", "", "ssh password — prefer --key; this lands in your shell history")
	f.StringVar(&o.keyPath, "key", "", "path to an ssh private key")
	f.StringVar(&o.knownHost, "known-hosts", "", "known_hosts file to verify the host key against (default: ~/.ssh/known_hosts)")
	f.BoolVar(&o.insecure, "insecure-host-key", false,
		"accept an UNVERIFIED ssh host key. The session is marked unverified for its whole life and the choice is in the audit log. "+
			"On an engagement you are often on a network the client does not control, holding credentials the client gave you: do not make this a habit.")
	f.IntVar(&o.port, "port", 0, "ssh port (default 22)")
	f.StringVar(&o.injectURL, "inject-url", "", "injectable URL for --transport inject, with "+remoteshell.InjectMarker+" where the command goes")
	f.StringVar(&o.injectSep, "inject-separator", "", "shell separator for the inject transport (default ;)")
	f.StringVar(&o.auditPath, "audit", "", "audit log path (default: <engagement-id>.shell.audit.jsonl)")
	f.StringVar(&o.queuePath, "approvals", "", "durable approval queue (default: <engagement-id>.approvals.json)")
	f.StringVar(&o.exec, "exec", "", `where shell-out tools run: ""=host, "wsl:<distro>"`)
	f.BoolVar(&o.yes, "yes", false, "pre-authorize every gated command in this session (recorded; use only when you are the authorized operator and know what you are about to run)")
	f.StringVar(&o.command, "command", "", "run ONE command and exit, instead of opening a prompt")
	return cmd
}

func (o *shellOptions) run(cmd *cobra.Command, _ []string) error {
	if o.engPath == "" {
		return fmt.Errorf("--engagement is required")
	}
	if o.target == "" {
		return fmt.Errorf("--target is required (the host to open the session on)")
	}
	out := cmd.OutOrStdout()

	eng, err := engagement.Load(o.engPath)
	if err != nil {
		return err
	}
	spec := strings.TrimSpace(o.exec)
	if spec == "" {
		spec = strings.TrimSpace(os.Getenv("TYTO_EXEC"))
	}
	if spec == "" && runtime.GOOS == "windows" {
		if d := detectKaliWSL(); d != "" {
			spec = "wsl:" + d
		}
	}
	if err := adapter.Configure(spec); err != nil {
		return fmt.Errorf("exec backend: %w", err)
	}
	// Fail closed on authorization exactly as `tyto run` and `tyto chain` do: a
	// forged or tampered grant aborts rather than silently degrading to no-auth.
	grants, err := eng.VerifiedGrants()
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}

	ap := strings.TrimSpace(o.auditPath)
	if ap == "" {
		ap = eng.ID + ".shell.audit.jsonl"
	}
	alog, closeAudit, err := audit.Open(ap)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = closeAudit() }()
	if err := alog.Record("authorization", map[string]any{
		"scope_hash": eng.ScopeHash(), "verified_grants": len(grants),
		"mode": "shell", "target": o.target, "session": o.name,
		"transport": o.transport, "self_attested": eng.Authorization.SelfAttested(),
	}); err != nil {
		return fmt.Errorf("write audit head: %w", err)
	}

	qp := strings.TrimSpace(o.queuePath)
	if qp == "" {
		qp = eng.ID + ".approvals.json"
	}
	queue, err := approval.Open(qp)
	if err != nil {
		return err
	}

	reg := defaultRegistry()
	g := guard.New(eng, toolSnapshot(reg), grants).WithClassifier(defaultClassifier())
	srv := mcpsrv.New(eng, reg, g, alog).WithApprovals(queue)
	wireCredReuse(reg, srv.State())

	store := evidence.NewMemStore()
	if restore, already := evidence.Install(store); !already {
		defer restore()
		srv.SetEvidence(store)
	}

	// Opening is itself a gated action: it is the moment a credential gets used
	// against a client host. The operator is right here, so ask them.
	openParams := o.openParams()
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	in := bufio.NewScanner(cmd.InOrStdin())

	fmt.Fprintf(out, "engagement %s (%s) — opening %s session %q on %s\n",
		eng.ID, eng.Client, o.transport, o.name, o.target)
	text, isErr := o.dispatch(ctx, srv, out, in, openParams)
	fmt.Fprintln(out, text)
	if isErr {
		return fmt.Errorf("the session did not open")
	}
	defer func() {
		// Close the session on the way out, through the same path, so the audit
		// log records the end as well as the beginning. A shell left open on a
		// client host after the operator has gone home is a finding against
		// yourself.
		closeText, _ := o.dispatch(ctx, srv, out, in, map[string]any{
			"op": "close", "session": o.name})
		fmt.Fprintln(out, closeText)
	}()

	// One-shot mode: run the command and leave. Used by scripts and by the
	// proving ground, where a prompt would hang.
	if strings.TrimSpace(o.command) != "" {
		text, isErr := o.dispatch(ctx, srv, out, in, map[string]any{
			"op": "run", "session": o.name, "command": o.command})
		fmt.Fprintln(out, text)
		if isErr {
			return fmt.Errorf("the command did not run")
		}
		return nil
	}

	fmt.Fprintf(out, "\nsession %q is open. `:info` describes it, `:exit` closes it.\n", o.name)
	for {
		fmt.Fprintf(out, "%s$ ", o.name)
		if !in.Scan() {
			fmt.Fprintln(out)
			return nil
		}
		line := strings.TrimSpace(in.Text())
		switch {
		case line == "":
			continue
		case line == ":exit" || line == ":quit":
			return nil
		case line == ":info":
			text, _ := o.dispatch(ctx, srv, out, in, map[string]any{"op": "list"})
			fmt.Fprintln(out, text)
			continue
		}
		text, _ := o.dispatch(ctx, srv, out, in, map[string]any{
			"op": "run", "session": o.name, "command": line})
		fmt.Fprintln(out, text)
	}
}

// dispatch sends one shellsession action through the MCP execute path and, when
// the guard holds it for approval, asks the operator in front of the terminal
// and relays their answer. Declining is a real outcome: the command does not
// run and the hold is in the audit log.
func (o *shellOptions) dispatch(ctx context.Context, srv *mcpsrv.Server, out interface {
	Write([]byte) (int, error)
}, in *bufio.Scanner, params map[string]any) (string, bool) {
	call := func(approve bool) (string, bool) {
		return srv.Call(ctx, "tyto_execute", map[string]any{
			"tool": "shellsession", "target": o.target, "params": params,
			"rationale": "operator-driven shell session (tyto shell)", "approve": approve,
		})
	}
	text, isErr := call(o.yes)
	if !strings.Contains(text, "BLOCKED") {
		return text, isErr
	}
	if o.yes {
		// Pre-authorized and still blocked: the guard denied it on something
		// approval cannot clear (scope, risk ceiling, a forbidden category).
		return text, isErr
	}
	cmdStr, _ := params["command"].(string)
	what := cmdStr
	if what == "" {
		what = fmt.Sprintf("op=%v", params["op"])
	}
	fmt.Fprintf(out, "\n%s\n", text)
	fmt.Fprintf(out, "approve: %s ? [y/N] ", what)
	if !in.Scan() {
		return "not approved (no answer); nothing ran", true
	}
	ans := strings.ToLower(strings.TrimSpace(in.Text()))
	if ans != "y" && ans != "yes" {
		return "declined by the operator; nothing ran", false
	}
	return call(true)
}

func (o *shellOptions) openParams() map[string]any {
	p := map[string]any{
		"op": "open", "session": o.name, "transport": o.transport,
	}
	if o.user != "" {
		p["user"] = o.user
	}
	if o.password != "" {
		p["password"] = o.password
	}
	if o.keyPath != "" {
		// The key is read here rather than passed as a path, so the adapter
		// never opens a file the guard did not rule on and a remote operator
		// cannot ask tyto to read an arbitrary file off the host.
		if b, err := os.ReadFile(o.keyPath); err == nil {
			p["private_key"] = string(b)
		} else {
			p["private_key_error"] = err.Error()
		}
	}
	if o.knownHost != "" {
		p["known_hosts"] = o.knownHost
	}
	if o.insecure {
		p["insecure_host_key"] = "true"
	}
	if o.port != 0 {
		p["port"] = fmt.Sprintf("%d", o.port)
	}
	if o.injectURL != "" {
		p["inject_url"] = o.injectURL
	}
	if o.injectSep != "" {
		p["inject_separator"] = o.injectSep
	}
	return p
}

// shellReadOnly is re-exported for the help text's benefit: the same classifier
// the console and the guard use decides what gets gated here.
var _ = shell.IsReadOnly
