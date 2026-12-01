package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/proxy"
	"github.com/dukotah/tyto/internal/rewrite"
	"github.com/dukotah/tyto/internal/session"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/store"
	"github.com/dukotah/tyto/pkg/version"
)

// newProxyCmd is item E4: a scoped intercepting proxy. The operator browses the
// in-scope application (by hand, or with a headless browser) and tyto learns the
// surface from the real session — the endpoints and parameters a crawler cannot
// guess — while archiving every in-scope exchange into the same HTTP archive a
// scan writes to.
//
// It issues no requests of its own and it decides nothing: the human at the
// keyboard is the actor, scope decides only what gets WRITTEN DOWN, and the
// learned surface is then subject to the same Scope Guard as anything else when
// `tyto run` acts on it.
func newProxyCmd() *cobra.Command {
	var (
		engPath      string
		addr         string
		caOut        string
		harOut       string
		statePath    string
		noArchive    bool
		noTLS        bool
		rulesPath    string
		checkOnly    string
		sessionsPath string
		pinSession   string
		sessionCheck bool
		quiet        bool
	)
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Scoped intercepting proxy — browse the target and tyto learns its surface",
		Long: "Run tyto as an HTTP/HTTPS proxy for an authorized engagement.\n\n" +
			"Point a browser (or a headless browser) at --addr and use the application.\n" +
			"Every IN-SCOPE exchange is archived (same archive as a scan, same redaction\n" +
			"and hashing) and learned into the asset graph as endpoints and parameters,\n" +
			"so a later `tyto run --resume` starts from the surface a real session walked.\n\n" +
			"Out-of-scope traffic is forwarded and never recorded; out-of-scope HTTPS is\n" +
			"tunnelled without being decrypted. HTTPS interception needs the run's CA to\n" +
			"be trusted by the browser — write it out with --ca-out.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()

			// --check-rewrite validates a rule file and exits. It needs no
			// engagement because it touches nothing.
			if checkOnly != "" {
				rules, err := rewrite.Load(checkOnly)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "%s: %d rule(s) OK\n", checkOnly, rules.Count())
				for i, name := range rules.Names() {
					fmt.Fprintf(out, "  %d. %s\n", i+1, name)
				}
				return nil
			}

			if engPath == "" {
				return fmt.Errorf("--engagement is required (or --check-rewrite to validate a rule file)")
			}
			eng, err := engagement.Load(engPath)
			if err != nil {
				return err
			}
			if err := eng.Validate(); err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			st := state.New()
			if statePath != "" {
				if snap, lerr := store.Load(statePath); lerr == nil {
					snap.Into(st)
					fmt.Fprintf(out, "loaded prior state from %s\n", statePath)
				}
			}

			var archive *evidence.MemStore
			if !noArchive {
				archive = evidence.NewMemStore()
			}

			var ca *proxy.CA
			if !noTLS {
				ca, err = proxy.NewCA("tyto interception CA — " + eng.ID)
				if err != nil {
					return err
				}
				if caOut != "" {
					if err := ca.WriteCert(caOut); err != nil {
						return err
					}
					fmt.Fprintf(out, "CA certificate written to %s (trust it in the browser you will drive; valid until %s)\n",
						caOut, ca.NotAfter().Format("2006-01-02 15:04"))
				} else {
					fmt.Fprintln(out, "HTTPS interception is on but --ca-out was not given: in-scope HTTPS will fail the")
					fmt.Fprintln(out, "browser's certificate check until you export and trust the CA.")
				}
			}

			// Named sessions (item E6): probe them up front so a dead credential
			// is known before the operator starts browsing.
			var sessions *session.Manager
			if sessionsPath != "" {
				sessions, err = session.Load(sessionsPath)
				if err != nil {
					return err
				}
				// A probe and a login are requests TYTO issues: never let a
				// session file point them at a host the engagement does not cover.
				for _, name := range sessions.RestrictTo(eng.Scope.Contains) {
					fmt.Fprintf(out, "warning: session %q probes outside the engagement scope; its liveness probe and re-auth are disabled\n", name)
				}
				fmt.Fprintf(out, "sessions (%d loaded from %s):\n", sessions.Len(), sessionsPath)
				for _, st := range sessions.CheckAll(ctx) {
					fmt.Fprintf(out, "  %s\n", st)
				}
				if sessionCheck {
					return nil
				}
			} else if pinSession != "" || sessionCheck {
				return fmt.Errorf("--session / --session-check need --sessions")
			}

			var pinned *session.Session
			if pinSession != "" {
				sess, st, serr := sessions.Ensure(ctx, pinSession)
				if sess == nil {
					return serr
				}
				if serr != nil {
					// Loud, but the operator may still want to browse: say what
					// they are about to send.
					fmt.Fprintf(out, "warning: session %q is DEAD (%s); pinning it anyway\n", pinSession, st.Reason)
				}
				pinned = sess
				fmt.Fprintf(out, "pinning session %q onto in-scope requests\n", pinSession)
			}

			var rules *rewrite.Engine
			if rulesPath != "" {
				rules, err = rewrite.Load(rulesPath)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "loaded %d rewrite rule(s) from %s: %s\n",
					rules.Count(), rulesPath, joinComma(rules.Names()))
			}

			opts := proxy.Options{
				Addr:  addr,
				Scope: eng.Scope,
				State: st,
				CA:    ca,
			}
			if archive != nil {
				opts.Store = archive
			}
			// Session pinning runs BEFORE the rules, so an explicit rule can still
			// override the pinned credential. Both apply to in-scope requests
			// only; the proxy enforces that, so neither can reach a third party.
			if rw := chainRewriters(pinned, rules); rw != nil {
				opts.Rewrite = rw
			}
			if !quiet {
				opts.Out = out
			}
			p := proxy.New(opts)

			fmt.Fprintf(out, "engagement %s — recording only what its scope contains\n", eng.ID)
			fmt.Fprintf(out, "configure your browser's HTTP and HTTPS proxy as %s, then use the app. Ctrl-C to stop.\n", addr)
			if err := p.ListenAndServe(ctx); err != nil {
				return err
			}

			// Summary: the measurable part. What did browsing actually teach us?
			s := p.Stats()
			fmt.Fprintf(out, "\nproxy summary\n")
			fmt.Fprintf(out, "  exchanges archived        %d\n", s.Recorded)
			fmt.Fprintf(out, "  forwarded, not recorded   %d\n", s.Passthrough)
			fmt.Fprintf(out, "  tunnelled (not decrypted) %d\n", s.Tunnelled)
			fmt.Fprintf(out, "  new endpoints learned     %d\n", s.Endpoints)
			fmt.Fprintf(out, "  new parameters learned    %d\n", s.Params)
			if s.RulesFired > 0 {
				fmt.Fprintf(out, "  rewrite rules fired       %d\n", s.RulesFired)
				for _, line := range p.RuleTrace() {
					fmt.Fprintf(out, "    %s\n", line)
				}
			}
			if s.Errors > 0 {
				fmt.Fprintf(out, "  exchanges that failed     %d\n", s.Errors)
			}

			if learned := learnedEndpoints(st); len(learned) > 0 {
				fmt.Fprintf(out, "\nsurface now in the graph (%d endpoints):\n", len(learned))
				for _, e := range learned {
					fmt.Fprintf(out, "  %s\n", e)
				}
			}

			if statePath != "" {
				if err := store.Save(statePath, store.Capture(st, nil)); err != nil {
					return err
				}
				fmt.Fprintf(out, "\nstate written to %s — `tyto run --resume` will start from this surface\n", statePath)
			}
			if harOut != "" && archive != nil {
				b, err := evidence.ExportHAR(archive, version.Version)
				if err != nil {
					return err
				}
				if err := os.WriteFile(harOut, b, 0o600); err != nil {
					return err
				}
				fmt.Fprintf(out, "HAR written to %s (%d exchanges)\n", harOut, archive.Len())
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVarP(&engPath, "engagement", "e", "", "path to the engagement file (required)")
	f.StringVar(&addr, "addr", "127.0.0.1:8081", "listen address for the proxy")
	f.StringVar(&caOut, "ca-out", "", "write the interception CA certificate here, to trust in the driving browser")
	f.StringVar(&harOut, "har-out", "", "on exit, export the archived exchanges as HAR 1.2")
	f.StringVar(&statePath, "state", "", "load and save the asset-graph snapshot here, so a later run resumes from the browsed surface")
	f.BoolVar(&noArchive, "no-archive", false, "learn the surface but do not archive exchange bodies")
	f.StringVar(&sessionsPath, "sessions", "", "named authenticated sessions with liveness detection and re-auth (see docs/PROXY.md)")
	f.StringVar(&pinSession, "session", "", "pin this named session's credential onto every in-scope request")
	f.BoolVar(&sessionCheck, "session-check", false, "probe every session once, print live/renewed/DEAD, and exit")
	f.StringVar(&rulesPath, "rewrite", "", "request-rewrite rules applied to in-scope requests (see docs/PROXY.md)")
	f.StringVar(&checkOnly, "check-rewrite", "", "validate a rewrite-rule file and exit (no engagement, no listener)")
	f.BoolVar(&noTLS, "no-tls-intercept", false, "never intercept HTTPS; tunnel every CONNECT blind")
	f.BoolVar(&quiet, "quiet", false, "do not print a line per exchange")
	cmd.MarkFlagsMutuallyExclusive("check-rewrite", "engagement")
	return cmd
}

// learnedEndpoints lists the endpoints the graph now holds that came from the
// proxy, with their parameter names, so the operator sees the surface they just
// taught tyto.
func learnedEndpoints(st *state.State) []string {
	params := map[string][]string{}
	for _, e := range st.Edges() {
		if e.Kind != state.EdgeHasParam {
			continue
		}
		params[e.FromKey] = append(params[e.FromKey], e.ToKey)
	}
	var out []string
	for _, n := range st.Graph() {
		if n.Kind != state.KindEndpoint || n.Attrs["source"] != "proxy" {
			continue
		}
		line := n.Value
		if m := n.Attrs["method"]; m != "" {
			line = m + " " + n.Value
		}
		if names := paramNames(params[n.Key]); len(names) > 0 {
			line += "  params: " + joinComma(names)
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

// paramNames turns param node keys ("param|<endpoint>#<name>") into names.
func paramNames(keys []string) []string {
	var out []string
	for _, k := range keys {
		name := k
		if i := lastIndexByte(name, '#'); i >= 0 {
			name = name[i+1:]
		}
		if name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func lastIndexByte(s string, b byte) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func joinComma(vals []string) string {
	out := ""
	for i, v := range vals {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}

// chainRewriters combines an optional pinned session and an optional rule set
// into one proxy.Rewriter. nil when there is nothing to do.
func chainRewriters(pinned *session.Session, rules *rewrite.Engine) proxy.Rewriter {
	if pinned == nil && rules.Count() == 0 {
		return nil
	}
	return rewriterChain{pinned: pinned, rules: rules}
}

type rewriterChain struct {
	pinned *session.Session
	rules  *rewrite.Engine
}

// Rewrite applies the pinned session first, then the rules, and traces both.
// The trace names the session, never its credential.
func (c rewriterChain) Rewrite(req *http.Request) ([]string, error) {
	var fired []string
	if c.pinned != nil {
		c.pinned.Apply(req)
		fired = append(fired, "session:"+c.pinned.Name)
	}
	if c.rules.Count() > 0 {
		names, err := c.rules.Rewrite(req)
		if err != nil {
			return fired, err
		}
		fired = append(fired, names...)
	}
	return fired, nil
}
