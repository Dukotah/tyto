// Package mcpsrv serves the tyto arsenal to an MCP client (Claude Code / Opus as
// the operator) over the Model Context Protocol (stdio JSON-RPC 2.0). The agent
// becomes the operator: it plans, adapts, and chains tools natively. tyto remains
// the BODY — every tool call is routed through the SAME deterministic Scope Guard,
// approval gate, and audit log the autonomous engine uses, so "full access" never
// means "bypass scope." The guard is the law; the agent cannot override it.
//
// Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout (the MCP stdio
// convention). stdout carries ONLY protocol frames; all human/log output goes to
// stderr so it never corrupts the channel.
//
// Safety invariants (identical to the engine's admit path):
//   - Unknown tool          => DENY (fail closed).
//   - Out-of-scope target   => DENY.
//   - Risk/category/time/auth over the ceiling => DENY.
//   - RequireApproval verdict, or a tool's ApprovalGater (the kali arsenal tool
//     for any non-read-only command) => BLOCKED until a human authorizes. The
//     human gate is the operator approving the agent's tool call (CC's own
//     permission prompt) and relaying it as approve:true; the guard still
//     re-checks scope/risk on the approved run.
//   - Every decision + action + result is written to the tamper-evident audit log.
//
// This package holds the whole server so it can be unit-tested; cmd/tyto/mcp.go is
// a thin Cobra shim that wires the process's registry/classifier and calls Run.
package mcpsrv

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/approval"
	"github.com/dukotah/tyto/internal/audit"
	"github.com/dukotah/tyto/internal/chain"
	"github.com/dukotah/tyto/internal/core"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	flagpkg "github.com/dukotah/tyto/internal/flag"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/report"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool"
	"github.com/dukotah/tyto/internal/tool/adapter"
	"github.com/dukotah/tyto/pkg/version"
)

// ProtocolVersion is the MCP revision this server speaks.
const ProtocolVersion = "2024-11-05"

// PerCallTimeout bounds a single tool execution so one hung scan can't wedge the
// whole session. Long scanners (nmap/nuclei) fit comfortably; raise if needed.
const PerCallTimeout = 15 * time.Minute

// Options is everything the command shim must supply. The registry, classifier
// and tool snapshot are injected rather than built here so cmd/tyto stays the one
// place that knows which adapters are armed.
type Options struct {
	EngagementPath string // required
	Exec           string // "" = host (auto-detect Kali WSL on Windows), "wsl:<distro>"
	AuditPath      string // "" = <engagement-id>.mcp.audit.jsonl
	// ApprovalPath is the durable approval queue + operator question channel
	// (items D1/A6/A9). "" = <engagement-id>.approvals.json. Persisting it is
	// what lets the owner clear a gate out-of-band, from another process, while
	// this driver is dead — and what stops the same question being asked twice.
	ApprovalPath string
	// ReportPath, when set, is a file the structured JSON report is written to
	// every time the driver renders one. An MCP session's result otherwise
	// exists only in the driver's own context: the model reads it, acts on it,
	// and it is gone when the process exits. That is fine for an operator
	// watching the transcript and useless for anything that has to CHECK the
	// result afterwards — a benchmark harness, a report pipeline, or an owner
	// who wants the file. `tyto run --report-out` has always done this; the
	// agent-driven path had no equivalent.
	ReportPath string

	Registry   *tool.Registry
	Classifier guard.RiskClassifier
	// Snapshot builds the guard's read-only tool authority (category + risk
	// ceiling per tool). Required: the guard never trusts model-supplied values.
	Snapshot func(*tool.Registry) map[string]guard.ToolMeta
	// DetectKaliWSL names an installed Kali WSL distro, or "" if none. Optional.
	DetectKaliWSL func() string
	// ResultByteCeiling caps the text of a single tool reply handed to the driver
	// (A4). 0 = TYTO_MCP_RESULT_BYTES, else DefaultResultByteCeiling. The raw
	// output is never discarded: it goes to the audit log and stays reachable
	// through tyto_result.
	ResultByteCeiling int
	// NoArchive disables the HTTP evidence archive. Leave it false: the archive
	// is what lets a finding cite the literal exchange that proves it, and what
	// makes the report flag an unbacked "validated" claim as unproven. Turning
	// it off does not make the session less safe (the guard is upstream of all
	// of this), but it does make the resulting report unprovable.
	NoArchive bool

	// WireState hands a tool the run's live state after the server is built, for
	// the adapters that read the run's own facts rather than their params (item
	// F3's credential-reuse engine resolves a credential handle out of the
	// credential store). It is a callback because the registry belongs to the
	// driver and the state belongs to the session, and neither should have to
	// import the other. Optional.
	WireState func(*tool.Registry, *state.State)

	Stdin  io.Reader // default os.Stdin
	Stdout io.Writer // default os.Stdout
	Stderr io.Writer // default os.Stderr
}

// Run loads the engagement, verifies authorization, opens the audit log, and
// serves MCP on stdio until the client closes the stream.
func Run(ctx context.Context, o Options) error {
	if strings.TrimSpace(o.EngagementPath) == "" {
		return fmt.Errorf("--engagement is required")
	}
	if o.Registry == nil || o.Snapshot == nil {
		return fmt.Errorf("mcpsrv: Registry and Snapshot are required")
	}
	stderr := o.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	eng, err := engagement.Load(o.EngagementPath)
	if err != nil {
		return err
	}

	// Route shell-out tools to an execution backend (same resolution as `tyto run`).
	spec := strings.TrimSpace(o.Exec)
	if spec == "" {
		spec = strings.TrimSpace(os.Getenv("TYTO_EXEC"))
	}
	if spec == "" && runtime.GOOS == "windows" && o.DetectKaliWSL != nil {
		if d := o.DetectKaliWSL(); d != "" {
			spec = "wsl:" + d
		}
	}
	if err := adapter.Configure(spec); err != nil {
		return fmt.Errorf("exec backend: %w", err)
	}

	// Verify authorization grants up front; fail closed on a bad one.
	grants, err := eng.VerifiedGrants()
	if err != nil {
		return fmt.Errorf("authorization: %w", err)
	}

	ap := o.AuditPath
	if ap == "" {
		ap = eng.ID + ".mcp.audit.jsonl"
	}
	alog, closeAudit, err := audit.Open(ap)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer closeAudit()

	reg := o.Registry
	g := guard.New(eng, o.Snapshot(reg), grants)
	if o.Classifier != nil {
		g = g.WithClassifier(o.Classifier)
	}

	if err := alog.Record("authorization", map[string]any{
		"scope_hash": eng.ScopeHash(), "verified_grants": len(grants),
		"mode": "mcp", "self_attested": eng.Authorization.SelfAttested(),
	}); err != nil {
		return fmt.Errorf("write audit head: %w", err)
	}

	qp := strings.TrimSpace(o.ApprovalPath)
	if qp == "" {
		qp = eng.ID + ".approvals.json"
	}
	queue, err := approval.Open(qp)
	if err != nil {
		return err
	}

	srv := NewWithCeiling(eng, reg, g, alog, o.ResultByteCeiling).WithApprovals(queue)
	srv.reportPath = strings.TrimSpace(o.ReportPath)
	if o.WireState != nil {
		o.WireState(reg, srv.state)
	}

	// HTTP archive. The engine installs one per run; an agent-driven session
	// needs the same thing for the same reason, or every finding it reports is
	// a claim with nothing behind it. Install() records ONLY requests tagged
	// with an action (execAction tags them), so nothing the driver itself does
	// off the tool path can enter a client-facing archive.
	archived := false
	if !o.NoArchive {
		store := evidence.NewMemStore()
		restore, already := evidence.Install(store)
		if already {
			fmt.Fprintln(stderr, "warning: an HTTP archive is already installed; this session will not record, and its report cannot prove a finding")
		} else {
			defer restore()
			srv.SetEvidence(store)
			archived = true
		}
	}

	fmt.Fprintf(stderr, "tyto mcp %s — engagement %s (%s)\n", version.Version, eng.ID, eng.Client)
	if spec != "" {
		fmt.Fprintf(stderr, "tool execution backend: %s\n", spec)
	} else {
		fmt.Fprintln(stderr, "tool execution backend: host")
	}
	fmt.Fprintf(stderr, "audit: %s — %d tools armed. Waiting for MCP client on stdio.\n", ap, len(reg.Names()))
	if p := queue.Pending(); len(p) > 0 {
		fmt.Fprintf(stderr, "approval queue: %s — %d request(s) already waiting on you (tyto approvals list)\n", qp, len(p))
	} else {
		fmt.Fprintf(stderr, "approval queue: %s\n", qp)
	}
	fmt.Fprintf(stderr, "result budget: %d bytes/call (full output in the audit log + tyto_result)\n", srv.ceilingBytes)
	if srv.reportPath != "" {
		fmt.Fprintf(stderr, "report-out: %s — rewritten on every JSON report the driver renders\n", srv.reportPath)
	}
	if archived {
		fmt.Fprintln(stderr, "evidence: HTTP archive recording — findings cite the exchange that proves them")
	} else {
		fmt.Fprintln(stderr, "evidence: NOT recording — every finding in this session's report will be flagged unproven")
	}

	return srv.Serve(ctx, o.Stdin, o.Stdout)
}

// Server holds the engagement body. Requests arrive serially over stdio, so no
// locking is needed beyond the state store's own.
type Server struct {
	// chainExchanges maps a chain stage's action id to the exchanges that stage
	// archived, so the capability finding minted for it after the run can cite
	// the traffic that proved it (see chain.go). It holds the last chain's map
	// only: a capability finding is recorded immediately after its chain runs.
	chainExchanges map[string][]string
	// flags collects flag-shaped strings out of what the arsenal captured, in
	// ctf mode only. Nil on an ordinary engagement, where a "flag" is not a
	// thing that exists and sweeping for one would be noise.
	flags    *flagpkg.Set
	flagsExt *flagpkg.Extractor
	eng      *engagement.Engagement
	reg      *tool.Registry
	guard    *guard.Guard
	state    *state.State
	audit    *audit.Log
	sessions map[string]string // host -> cookie, replayed to later actions
	chains   []*chain.Chain    // exploitation chains recorded this session (F1)
	actionNo atomic.Int64
	// results holds the last N full adapter results for tyto_result drill-down,
	// so the per-call summary can stay inside ceilingBytes without losing data.
	results      *resultStore
	ceilingBytes int
	// approvals is the durable approval queue and operator question channel. It
	// holds the ANSWERS to gates the guard already imposed; it never decides
	// whether a gate applies. Never nil — NewWithCeiling installs an in-memory
	// queue, which WithApprovals replaces with the persisted one.
	approvals *approval.Queue

	// reportPath mirrors every rendered JSON report to this file, or "" to keep
	// the report inside the session. See Options.ReportPath.
	reportPath string

	// evidence is the HTTP archive this session records into, or nil. It is what
	// makes an agent-driven report provable: without it every finding the agent
	// claims is validated would be reported with nothing behind it, and the
	// proof gate downstream (internal/report, and the range scorer) would credit
	// the claim. SetEvidence wires it; cmd/tyto/mcp.go installs the recorder.
	evidence evidence.Store

	// core is the typed event-log append path (internal/core). Every world-model
	// mutation this session makes goes through it, into the SAME log and the same
	// hash chain as s.audit, so an engagement driven over MCP can be rebuilt from
	// its log with `tyto replay` instead of dying with the process.
	core *core.Core
}

// engagementID is a nil-safe read of the engagement's ID, so constructing a
// server without one (some tests do) cannot panic.
func engagementID(eng *engagement.Engagement) string {
	if eng == nil {
		return ""
	}
	return eng.ID
}

// SetEvidence attaches the HTTP archive this session records into. Pass the same
// store that was handed to evidence.Install, so the exchanges the recording
// transport captures are the ones the report can cite. Nil disables the evidence
// plane, which is honest but weaker: the report then says 0 exchanges and every
// finding is flagged unproven rather than silently counted as proven.
// It also installs the evidence contract on the shared state: with an archive
// attached, a finding claiming direct observation must have proof bound to it or
// it enters as advisory (see internal/state/proofcontract.go). Without an
// archive there is nothing to ask, so the contract stays inert and the session
// behaves as before.
func (s *Server) SetEvidence(st evidence.Store) {
	s.evidence = st
	if st == nil {
		s.state.SetProofOracle(nil)
		return
	}
	s.state.SetProofOracle(func(f state.Finding) bool { return evidence.HasProof(st, f.ID) })
}

// mirrorReport writes the rendered JSON report to reportPath, atomically, and
// returns "" on success or a note to append to the driver's reply on failure.
// Atomic because a harness or an owner may read this file while a session is
// still running, and half a JSON document is worse than a stale one.
func (s *Server) mirrorReport(b []byte) string {
	if s.reportPath == "" {
		return ""
	}
	tmp := s.reportPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "note: could not write --report-out: " + err.Error()
	}
	if err := os.Rename(tmp, s.reportPath); err != nil {
		_ = os.Remove(tmp)
		return "note: could not replace --report-out: " + err.Error()
	}
	return ""
}

// New builds a server over an already-wired engagement, registry, guard and audit
// log. Exported so tests can drive the handler table directly.
func New(eng *engagement.Engagement, reg *tool.Registry, g *guard.Guard, alog *audit.Log) *Server {
	return NewWithCeiling(eng, reg, g, alog, 0)
}

// NewWithCeiling is New with an explicit per-call result byte ceiling (0 =
// resolve from TYTO_MCP_RESULT_BYTES, else DefaultResultByteCeiling).
func NewWithCeiling(eng *engagement.Engagement, reg *tool.Registry, g *guard.Guard, alog *audit.Log, ceiling int) *Server {
	return &Server{
		eng:   eng,
		reg:   reg,
		guard: g,
		state: state.New(),
		audit: alog,
		// The MCP session's audit log doubles as its typed event log
		// (internal/core), so an agent-driven engagement is replayable from its
		// log alone. core.New(nil) is nil and a nil *core.Core writes straight to
		// state, so a test server built without a log behaves as it always did.
		core:         core.New(alog, core.Options{Actor: "mcp", Engagement: engagementID(eng)}),
		sessions:     make(map[string]string),
		results:      newResultStore(resultStoreCap),
		ceilingBytes: resolveCeiling(ceiling),
		approvals:    approval.NewMemory(),
		flags:        newFlagSet(eng),
		flagsExt:     newFlagExtractor(eng),
	}
}

// newFlagSet and newFlagExtractor are nil outside ctf mode, deliberately. On a
// client engagement a "flag" is not a thing that exists, and sweeping every tool
// result for one would be noise in the artefact a client reads.
func newFlagSet(eng *engagement.Engagement) *flagpkg.Set {
	if eng == nil || !eng.CTFMode() {
		return nil
	}
	return flagpkg.NewSet()
}

func newFlagExtractor(eng *engagement.Engagement) *flagpkg.Extractor {
	if eng == nil || !eng.CTFMode() {
		return nil
	}
	pattern := ""
	if eng.Contest != nil {
		pattern = eng.Contest.FlagPattern
	}
	// The pattern was already compiled once by validation, so an error here is
	// impossible in practice; falling back to the defaults rather than failing
	// the session is the right answer if it ever is not.
	ext, err := flagpkg.New(pattern)
	if err != nil {
		ext, _ = flagpkg.New("")
	}
	return ext
}

// sweepForFlags collects flag candidates from one action's output. It is a no-op
// outside ctf mode.
//
// It runs on the RESULT TEXT the tool produced, which is the same text the audit
// log records — so a flag this finds is a flag the run can show the provenance
// of. It also notes the action's own params as "sent", so a challenge echoing
// the operator's payload back is marked as an echo rather than celebrated as a
// capture.
func (s *Server) sweepForFlags(toolName, target, actionID string, params map[string]string, res *action.Result) {
	if s.flags == nil || s.flagsExt == nil || res == nil {
		return
	}
	for _, v := range params {
		s.flagsExt.NoteSent(v)
	}
	s.flags.Add(s.flagsExt.Extract(res.Output, toolName, target, actionID)...)
	for _, f := range res.Findings {
		s.flags.Add(s.flagsExt.Extract(f.Evidence, toolName, target, actionID)...)
	}
}

// Flags exposes the collected candidates (the CLI and the MCP tool read it).
func (s *Server) Flags() *flagpkg.Set { return s.flags }

// WithApprovals attaches the durable approval queue (D1) and returns the server.
// Without it, approvals live only in this process — the pre-D1 behaviour.
func (s *Server) WithApprovals(q *approval.Queue) *Server {
	if q != nil {
		s.approvals = q
	}
	return s
}

// Approvals exposes the queue (tests, and the console read path).
func (s *Server) Approvals() *approval.Queue { return s.approvals }

// State exposes the shared knowledge store (assets/findings/credentials).
func (s *Server) State() *state.State { return s.state }

// Chains are the exploitation chains recorded in this session (F1). They are
// surfaced by tyto_state and attached to the rendered report.
func (s *Server) Chains() []*chain.Chain { return s.chains }

// RecordChain appends a finished chain to the session.
func (s *Server) RecordChain(c *chain.Chain) { s.chains = append(s.chains, c) }

// Ledger is the run's capability ledger (F2): the typed facts the state store
// already holds, plus every capability a recorded chain stage actually gained.
// It is recomputed on each call so it can never drift from the state it reads.
func (s *Server) Ledger() *chain.Ledger {
	l := chain.LedgerFromState(s.state)
	for _, c := range s.chains {
		for _, cp := range c.LedgerCaps {
			l.Grant(cp)
		}
	}
	return l
}

// ---- JSON-RPC plumbing ----------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve reads newline-delimited JSON-RPC frames from in and writes replies to out.
// nil in/out default to os.Stdin / os.Stdout.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	r := bufio.NewReaderSize(in, 1<<20)
	w := bufio.NewWriter(out)
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			s.handle(ctx, bytes.TrimSpace(line), w)
			w.Flush()
		}
		if err != nil {
			return nil // EOF or client closed stdin → clean shutdown
		}
	}
}

func (s *Server) handle(ctx context.Context, line []byte, w *bufio.Writer) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.write(w, &rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	switch req.Method {
	case "initialize":
		s.reply(w, req.ID, map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{},
				// Resources are the methodology: the PTES phases and the
				// per-class playbooks (item A10). Reference material the driver
				// READS, as against the tools it calls.
				"resources": map[string]any{},
			},
			"serverInfo": map[string]any{"name": "tyto", "version": version.Version},
		})
	case "notifications/initialized", "notifications/cancelled":
		// notifications: no response
	case "ping":
		s.reply(w, req.ID, map[string]any{})
	case "resources/list":
		s.reply(w, req.ID, map[string]any{"resources": ResourceManifest()})
	case "resources/templates/list":
		s.reply(w, req.ID, map[string]any{"resourceTemplates": []map[string]any{}})
	case "resources/read":
		s.handleResourceRead(req, w)
	case "tools/list":
		s.reply(w, req.ID, map[string]any{"tools": ToolManifest()})
	case "tools/call":
		s.handleToolCall(ctx, req, w)
	default:
		if !isNotification {
			s.write(w, &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}})
		}
	}
}

func (s *Server) reply(w *bufio.Writer, id json.RawMessage, result any) {
	if len(id) == 0 {
		return
	}
	s.write(w, &rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func (s *Server) write(w *bufio.Writer, resp *rpcResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		b, _ = json.Marshal(&rpcResponse{JSONRPC: "2.0", ID: resp.ID, Error: &rpcError{Code: -32603, Message: "marshal error"}})
	}
	w.Write(b)
	w.WriteByte('\n')
}

// textResult wraps a plain-text tool result in the MCP content envelope.
func textResult(isErr bool, s string) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": s}},
		"isError": isErr,
	}
}

// ---- tool dispatch --------------------------------------------------------

// ToolHandler runs one MCP tool call. It returns the reply text and whether the
// reply is an error (the MCP `isError` flag). A BLOCKED approval gate is NOT an
// error — it is a normal, actionable verdict.
type ToolHandler func(ctx context.Context, args map[string]any) (string, bool)

// Handlers is the handler table: MCP tool name → handler. Every name here must
// appear in ToolManifest and vice versa (asserted in the package tests).
func (s *Server) Handlers() map[string]ToolHandler {
	return map[string]ToolHandler{
		"tyto_scope": func(context.Context, map[string]any) (string, bool) {
			return s.scopeText(), false
		},
		"tyto_list_tools": func(_ context.Context, args map[string]any) (string, bool) {
			return s.listToolsText(argStr(args, "category")), false
		},
		"tyto_find_tools": func(_ context.Context, args map[string]any) (string, bool) {
			return s.findToolsText(argStr(args, "intent"), argInt(args, "limit"))
		},
		"tyto_state": func(_ context.Context, args map[string]any) (string, bool) {
			return s.stateText(argStr(args, "scope"))
		},
		"tyto_findings": func(context.Context, map[string]any) (string, bool) {
			return s.findingsText(), false
		},
		"tyto_capabilities": func(context.Context, map[string]any) (string, bool) {
			return s.capabilityText(), false
		},
		"tyto_report": func(_ context.Context, args map[string]any) (string, bool) {
			return s.renderReport(argStr(args, "format"))
		},
		// The chain driver (chain.go). It dispatches every stage through the same
		// execAction path tyto_execute uses, and records the finished chain with
		// RecordChain so its ledger reaches tyto_report and tyto_capabilities.
		"tyto_chain_run": func(ctx context.Context, args map[string]any) (string, bool) {
			return s.chainRunText(ctx, argStr(args, "chain"), argStr(args, "stages"),
				argStr(args, "id"), argStr(args, "name"), argBool(args, "approve"))
		},
		"tyto_chain_show": func(_ context.Context, args map[string]any) (string, bool) {
			return s.chainShowText(argStr(args, "chain"))
		},
		// Synthesis (chain.Suggest): the ladder DERIVED from what this session
		// has already observed, instead of one the driver has to compose stage
		// by stage. Read-only — it proposes and executes nothing.
		// ctf mode only: the candidates collected out of what the arsenal
		// captured. Read-only.
		"tyto_flags": func(context.Context, map[string]any) (string, bool) {
			return s.flagsText()
		},
		"tyto_chain_suggest": func(_ context.Context, args map[string]any) (string, bool) {
			return s.chainSuggestText(argInt(args, "max_stages"))
		},
		"tyto_execute": func(ctx context.Context, args map[string]any) (string, bool) {
			return s.execAction(ctx, argStr(args, "tool"), argStr(args, "target"),
				argParams(args, "params"), argStr(args, "rationale"), argBool(args, "approve"))
		},
		"tyto_ask_operator": func(_ context.Context, args map[string]any) (string, bool) {
			return s.askOperatorText(argStr(args, "id"), argStr(args, "kind"),
				argStr(args, "question"), argStr(args, "context"))
		},
		"tyto_pending": func(context.Context, map[string]any) (string, bool) {
			return s.pendingText()
		},
		"tyto_approve": func(_ context.Context, args map[string]any) (string, bool) {
			approve := true
			if _, ok := args["approve"]; ok {
				approve = argBool(args, "approve")
			}
			return s.approveText(argStr(args, "id"), argStr(args, "by"), argStr(args, "note"), approve)
		},
		"tyto_result": func(_ context.Context, args map[string]any) (string, bool) {
			return s.resultDrillDown(argStr(args, "id"), argStr(args, "path"))
		},
		"tyto_kali": func(ctx context.Context, args map[string]any) (string, bool) {
			return s.execAction(ctx, "kali", argStr(args, "target"),
				map[string]string{"command": argStr(args, "command")},
				argStr(args, "rationale"), argBool(args, "approve"))
		},
	}
}

// Call dispatches one tool call through the handler table.
func (s *Server) Call(ctx context.Context, name string, args map[string]any) (string, bool) {
	h, ok := s.Handlers()[name]
	if !ok {
		return "unknown tool: " + name, true
	}
	return h(ctx, args)
}

// handleResourceRead serves one resources/read. An unknown URI is a JSON-RPC
// error (-32602, invalid params), not an empty document, so a driver that
// mistyped a URI learns that rather than reading nothing.
func (s *Server) handleResourceRead(req rpcRequest, w *bufio.Writer) {
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		s.write(w, &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid resources/read params: " + err.Error()}})
		return
	}
	body, err := ReadResource(p.URI)
	if err != nil {
		s.write(w, &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}})
		return
	}
	s.reply(w, req.ID, map[string]any{"contents": []map[string]any{
		{"uri": p.URI, "mimeType": "text/markdown", "text": body},
	}})
}

func (s *Server) handleToolCall(ctx context.Context, req rpcRequest, w *bufio.Writer) {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		s.reply(w, req.ID, textResult(true, "invalid tools/call params: "+err.Error()))
		return
	}
	out, isErr := s.Call(ctx, p.Name, p.Arguments)
	s.reply(w, req.ID, textResult(isErr, out))
}

// renderReport renders the engagement report in the requested format.
//
// "md" (the default, and what an operator wants to read) and "json" — the same
// structure `tyto run --report-format json` writes, so an agent-driven session
// can be scored by exactly the same tooling as an engine-driven one. That is
// what makes a range submission comparable: the scorer never has to know which
// brain was in the seat. Facts only; this is the recorded state, not narrative.
func (s *Server) renderReport(format string) (string, bool) {
	// Build once and attach this session's chains before rendering, so BOTH
	// formats carry the capability ledger. The JSON form is what the range
	// scorer reads chain depth from — rendering it without AttachChains would
	// report depth 0 on a run that actually crossed stages.
	r := report.BuildWithEvidence(s.eng, s.state, s.evidence)
	r.AttachChains(s.chains)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "md", "markdown":
		return report.RenderReport(r), false
	case "json":
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return "report: cannot render json: " + err.Error(), true
		}
		// Mirror it to disk when asked. A write failure is reported to the
		// driver and does NOT withhold the report: the report is the answer to
		// what was asked, and the file is a convenience on top of it.
		if note := s.mirrorReport(b); note != "" {
			return string(b) + "\n" + note, false
		}
		return string(b), false
	default:
		return fmt.Sprintf("report: unknown format %q (want md|json)", format), true
	}
}

// flagsText is the tyto_flags handler: the flag candidates this session
// collected, with where each came from.
//
// Outside ctf mode it says so rather than returning an empty list, because an
// agent that asked the question deserves to know the answer is "that is not what
// this engagement is" and not "none found".
func (s *Server) flagsText() (string, bool) {
	if s.flags == nil {
		return "NOT A CTF ENGAGEMENT. This session is running under mode: " +
			strings.TrimSpace(engagementMode(s.eng)) + ", where a flag is not a thing that " +
			"exists — the deliverable is a report of findings with the evidence behind them " +
			"(tyto_report, tyto_findings). Flag collection is only active under mode: ctf " +
			"with a contest profile.", false
	}
	return s.flags.Render(), false
}

// engagementMode names the profile for operator-facing text.
func engagementMode(eng *engagement.Engagement) string {
	switch {
	case eng == nil:
		return "pentest"
	case eng.CTFMode():
		return "ctf"
	case eng.BountyMode():
		return "bounty"
	default:
		return "pentest"
	}
}
