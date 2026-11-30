package mcpsrv

// A4 — token-budgeted tool results.
//
// Context, not dollars, is the scarce resource when a frontier model is the
// operator (ARMADA-100 §2.4). A single nuclei or gobuster run can emit megabytes;
// pasting that into the driver's window burns the window the engagement needs to
// reason. So every adapter result now passes through a summarizer with a hard
// per-call byte ceiling, and carries a `result_id`. The raw blob is NOT dropped:
// it is already written to the tamper-evident audit log (the evidence of record)
// and is held for the session in this store, reachable with
// `tyto_result{id, path}` when the driver decides it actually needs it.
//
// This is a context-economy change, not a safety change: nothing here touches the
// guard, the approval gate, or what gets audited. The audit record still carries
// the complete output exactly as before.

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/dukotah/tyto/internal/action"
)

const (
	// DefaultResultByteCeiling is the per-call ceiling on the text handed back to
	// the driver. Roughly 2k tokens: enough for a header, the structured findings
	// and a useful slice of raw output.
	DefaultResultByteCeiling = 8192
	// MinResultByteCeiling floors a configured ceiling so a pathological setting
	// cannot squeeze out the result_id the driver needs to drill down.
	MinResultByteCeiling = 1024
	// maxListedItems caps how many findings/assets are enumerated inline. The
	// rest are reachable through tyto_result.
	maxListedItems = 25
	// resultStoreCap is how many results stay drillable; oldest evicted first.
	resultStoreCap = 64
)

// resolveCeiling picks the per-call ceiling: the explicit option, else
// TYTO_MCP_RESULT_BYTES, else the default. Always at least MinResultByteCeiling.
func resolveCeiling(opt int) int {
	n := opt
	if n <= 0 {
		if v := strings.TrimSpace(os.Getenv("TYTO_MCP_RESULT_BYTES")); v != "" {
			if parsed, err := strconv.Atoi(v); err == nil {
				n = parsed
			}
		}
	}
	if n <= 0 {
		n = DefaultResultByteCeiling
	}
	if n < MinResultByteCeiling {
		n = MinResultByteCeiling
	}
	return n
}

// storedResult is one drillable adapter result.
type storedResult struct {
	id     string
	tool   string
	target string
	res    action.Result
}

// resultStore holds the last N full results for drill-down. Bounded so a long
// engagement cannot grow the server without limit.
type resultStore struct {
	mu    sync.Mutex
	cap   int
	byID  map[string]storedResult
	order []string
}

func newResultStore(capacity int) *resultStore {
	if capacity <= 0 {
		capacity = resultStoreCap
	}
	return &resultStore{cap: capacity, byID: make(map[string]storedResult, capacity)}
}

func (rs *resultStore) put(sr storedResult) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if _, exists := rs.byID[sr.id]; !exists {
		rs.order = append(rs.order, sr.id)
	}
	rs.byID[sr.id] = sr
	for len(rs.order) > rs.cap {
		delete(rs.byID, rs.order[0])
		rs.order = rs.order[1:]
	}
}

func (rs *resultStore) get(id string) (storedResult, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	sr, ok := rs.byID[id]
	return sr, ok
}

func (rs *resultStore) ids() []string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := make([]string, len(rs.order))
	copy(out, rs.order)
	return out
}

// view renders a stored result as a navigable JSON-ish tree. Credentials are
// rendered through Credential.Redacted() — the plaintext secret is never put in
// the driver's context, matching the summary's existing behaviour.
func (sr storedResult) view() map[string]any {
	res := sr.res
	findings := make([]any, 0, len(res.Findings))
	for _, f := range res.Findings {
		findings = append(findings, map[string]any{
			"id": f.ID, "title": f.Title, "target": f.Target,
			"severity": f.Severity.String(), "validated": f.Validated,
			"description": f.Description, "evidence": f.Evidence,
			"repro": f.Repro, "impact": f.Impact, "cvss": f.CVSS, "tool": f.Tool,
		})
	}
	assets := make([]any, 0, len(res.Assets))
	for _, a := range res.Assets {
		assets = append(assets, map[string]any{"type": a.Type, "value": a.Value, "attrs": a.Attrs})
	}
	creds := make([]any, 0, len(res.Credentials))
	for _, c := range res.Credentials {
		creds = append(creds, c.Redacted())
	}
	v := map[string]any{
		"id": sr.id, "tool": sr.tool, "target": sr.target,
		"success": res.Success, "error": res.Err, "duration": dur(res),
		"output_bytes": len(res.Output), "output": res.Output,
		"findings": findings, "assets": assets, "credentials": creds,
	}
	if res.Session != nil {
		// The cookie is a live credential; report only that a session exists.
		v["session"] = map[string]any{"host": res.Session.Host, "cookie": "[redacted]"}
	}
	return v
}

// resultDrillDown implements tyto_result{id, path}: fetch one branch of a stored
// result in full. This is the escape hatch that makes the per-call ceiling safe —
// nothing is lost, the driver just has to ask for it.
func (s *Server) resultDrillDown(id, path string) (string, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		ids := s.results.ids()
		if len(ids) == 0 {
			return "ERROR: 'id' is required. No results are stored yet — run tyto_execute first.", true
		}
		return fmt.Sprintf("ERROR: 'id' is required. Stored result ids: %s", strings.Join(ids, ", ")), true
	}
	sr, ok := s.results.get(id)
	if !ok {
		ids := s.results.ids()
		msg := fmt.Sprintf("ERROR: no stored result %q. ", id)
		if len(ids) == 0 {
			return msg + "Nothing is stored yet (or it was evicted); the full output is still in the audit log.", true
		}
		return msg + "Available ids: " + strings.Join(ids, ", ") +
			" (older results are evicted from memory; the full output is still in the audit log).", true
	}

	view := sr.view()
	path = strings.Trim(strings.TrimSpace(path), ".")
	if path == "" {
		// No path: list what can be drilled into rather than dumping everything.
		keys := make([]string, 0, len(view))
		for k := range view {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return fmt.Sprintf("result %s (%s %s) — paths: %s\nAsk for one, e.g. tyto_result {id:%q, path:\"output\"}.",
			sr.id, sr.tool, sr.target, strings.Join(keys, ", "), sr.id), false
	}

	node, err := walkPath(view, path)
	if err != nil {
		return fmt.Sprintf("ERROR: %v (result %s)", err, sr.id), true
	}
	if str, ok := node.(string); ok {
		if str == "" {
			return fmt.Sprintf("(result %s path %q is empty)", sr.id, path), false
		}
		return str, false
	}
	b, mErr := json.MarshalIndent(node, "", "  ")
	if mErr != nil {
		return fmt.Sprintf("ERROR: cannot render result %s path %q: %v", sr.id, path, mErr), true
	}
	return string(b), false
}

// walkPath resolves a dotted path ("findings.0.title") through a decoded tree.
func walkPath(root any, path string) (any, error) {
	node := root
	for _, seg := range strings.Split(path, ".") {
		switch cur := node.(type) {
		case map[string]any:
			next, ok := cur[seg]
			if !ok {
				keys := make([]string, 0, len(cur))
				for k := range cur {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				return nil, fmt.Errorf("no such path segment %q; available: %s", seg, strings.Join(keys, ", "))
			}
			node = next
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil {
				return nil, fmt.Errorf("path segment %q is not a list index (list has %d items)", seg, len(cur))
			}
			if i < 0 || i >= len(cur) {
				return nil, fmt.Errorf("index %d out of range (list has %d items)", i, len(cur))
			}
			node = cur[i]
		default:
			return nil, fmt.Errorf("path segment %q applied to a scalar", seg)
		}
	}
	return node, nil
}

// summarize renders the driver-facing reply for one adapter result under the
// per-call byte ceiling. The structured part (status, counts, findings, assets)
// is kept whole wherever it fits, because it is the part the driver reasons over;
// the raw output blob gets whatever budget is left, with a pointer to the rest.
func (s *Server) summarize(id, toolName, target string, res action.Result, nf, na, nc int) string {
	ceiling := s.ceilingBytes
	var b strings.Builder
	status := "OK"
	if !res.Success {
		status = "completed (no success flag)"
	}
	fmt.Fprintf(&b, "[%s] %s %s — %s\n", status, toolName, target, dur(res))
	if res.Err != "" {
		fmt.Fprintf(&b, "note: %s\n", res.Err)
	}
	fmt.Fprintf(&b, "new: %d finding(s), %d asset(s), %d credential(s)\n", nf, na, nc)
	fmt.Fprintf(&b, "result_id: %s (drill down with tyto_result {id:%q, path:\"output\"})\n", id, id)

	if len(res.Findings) > 0 {
		b.WriteString("\nfindings this run:\n")
		for i, f := range res.Findings {
			if i == maxListedItems {
				fmt.Fprintf(&b, "  … %d more (tyto_result {id:%q, path:\"findings\"})\n", len(res.Findings)-i, id)
				break
			}
			mark := ""
			if f.Validated {
				mark = " [validated]"
			}
			fmt.Fprintf(&b, "  - [%s] %s (%s)%s\n", f.Severity.String(), f.Title, f.Target, mark)
		}
	}
	if len(res.Assets) > 0 {
		b.WriteString("\nassets this run:\n")
		for i, as := range res.Assets {
			if i == maxListedItems {
				fmt.Fprintf(&b, "  … %d more (tyto_result {id:%q, path:\"assets\"})\n", len(res.Assets)-i, id)
				break
			}
			fmt.Fprintf(&b, "  - %s: %s\n", as.Type, as.Value)
		}
	}

	head := b.String()
	out := strings.TrimRight(res.Output, "\n")
	if out == "" {
		return clampUTF8(head, ceiling)
	}

	// Budget what is left for the raw output, keeping room for the pointer line.
	pointer := fmt.Sprintf("… output truncated: %d of %d bytes shown. Full output: tyto_result {id:%q, path:\"output\"}\n", 0, len(out), id)
	budget := ceiling - len(head) - len("\noutput:\n") - len(pointer) - 16
	if budget < 160 {
		// No room for a useful slice: hand over the pointer alone.
		return clampUTF8(head+fmt.Sprintf("\noutput: %d bytes withheld to stay inside the %d-byte context budget. Fetch with tyto_result {id:%q, path:\"output\"}\n",
			len(out), ceiling, id), ceiling)
	}
	if len(out) <= budget {
		return clampUTF8(head+"\noutput:\n"+out+"\n", ceiling)
	}
	shown := clampUTF8(out, budget)
	return clampUTF8(head+"\noutput:\n"+shown+"\n"+
		fmt.Sprintf("… output truncated: %d of %d bytes shown. Full output: tyto_result {id:%q, path:\"output\"}\n",
			len(shown), len(out), id), ceiling)
}

// clampUTF8 truncates s to at most n bytes without splitting a rune, so the
// reply never carries a broken sequence into the JSON-RPC frame.
func clampUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
